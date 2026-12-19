module EchSpec
  module Spec
    class Generic5_1_9 < WithSocket
      # The client-facing server computes ClientHelloInner by reversing this
      # process. First, it parses EncodedClientHelloInner, interpreting all
      # bytes after client_hello as padding. If any padding byte is non-zero,
      # the server MUST abort the connection with an "illegal_parameter"
      # alert.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-5.1-9

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '5.1-9',
          [
            SpecCase.new(
              'accepts ECH and completes the handshake, if EncodedClientHelloInner is not padded.',
              method(:validate_no_padding_encoded_ch_inner)
            ),
            SpecCase.new(
              'accepts ECH and completes the handshake, if EncodedClientHelloInner is padded with 295 zero bytes.',
              method(:validate_long_padding_encoded_ch_inner)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_no_padding_encoded_ch_inner(hostname, port, ech_config)
        Generic5_1_9.new.do_validate_no_padding_encoded_ch_inner(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_no_padding_encoded_ch_inner(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_padding(socket, hostname, ech_config, NoPaddingECH)
          validate_handshake(transcript, key_schedule)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_long_padding_encoded_ch_inner(hostname, port, ech_config)
        Generic5_1_9.new.do_validate_long_padding_encoded_ch_inner(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_long_padding_encoded_ch_inner(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_padding(socket, hostname, ech_config, LongPaddingECH)
          validate_handshake(transcript, key_schedule)
        end
      end

      # @param transcript [TTTLS13::Transcript]
      # @param key_schedule [TTTLS13::KeySchedule | NilClass]
      #
      # @return [EchSpec::Ok | Err]
      def validate_handshake(transcript, key_schedule)
        sh, = transcript[TTTLS13::SH]
        return Err.new('the last 8 bytes of ServerHello.random did not match accept_confirmation', message_stack) \
          unless sh.random[-8..] == key_schedule.accept_confirmation

        validate_server_handshake_messages(transcript, key_schedule)
      end

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch_with_padding(socket, hostname, ech_config, ech)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, inner, = ech.offer_ech(inner, ech_config, selector)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << inner
        @stack << ch

        transcript = TTTLS13::Transcript.new
        transcript[TTTLS13::CH] = [inner, inner.serialize]
        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv
        raise Error::BeforeTargetSituationError, 'not received ServerHello' \
          unless recv.is_a?(TTTLS13::Message::ServerHello) && !recv.hrr?

        sh = recv
        transcript[TTTLS13::SH] = [sh, sh.serialize]
        kse = sh.extensions[TTTLS13::Message::ExtensionType::KEY_SHARE]
                .key_share_entry.first
        key_schedule = TTTLS13::KeySchedule.new(
          psk: nil,
          shared_secret: shared_secret.build(kse.group, kse.key_exchange),
          cipher_suite: sh.cipher_suite,
          transcript:
        )
        return [transcript, key_schedule] \
          unless sh.random[-8..] == key_schedule.accept_confirmation

        [TLS13Client.recv_server_handshake_messages(conn, transcript, key_schedule, @stack), key_schedule]
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength

      NoPaddingECH = TTTLS13::ECH.dup
      module NoPaddingECH
        singleton_class.prepend(
          Module.new do
            # @param s [String]
            # @param _server_name_length [Integer]
            # @param _maximum_name_length [Integer]
            #
            # @return [String]
            def padding_encoded_ch_inner(s,
                                         _server_name_length,
                                         _maximum_name_length)
              s # EncodedClientHelloInner is not padded
            end
          end
        )
      end

      LongPaddingECH = TTTLS13::ECH.dup
      module LongPaddingECH
        using TTTLS13::Refinements

        MAX_NAME_LEN = 255       # maximum_name_length (uint8) is at most 255
        SERVER_NAME_EXT_LEN = 9  # added with the name, if ClientHelloInner has no "server_name"
        MAX_ROUND_UP_LEN = 31    # rounding up to a multiple of 32 bytes adds at most 31 bytes

        # the longest padding in the recommended padding scheme (Section 6.1.3)
        LONG_PADDING_LEN = MAX_NAME_LEN + SERVER_NAME_EXT_LEN + MAX_ROUND_UP_LEN

        singleton_class.prepend(
          Module.new do
            # @param s [String]
            # @param _server_name_length [Integer]
            # @param _maximum_name_length [Integer]
            #
            # @return [String]
            def padding_encoded_ch_inner(s,
                                         _server_name_length,
                                         _maximum_name_length)
              s + LONG_PADDING_LEN.zeros # EncodedClientHelloInner is padded with 295 zero bytes
            end
          end
        )
      end
    end
  end
end
