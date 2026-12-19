module EchSpec
  module Spec
    class Generic5_1_10 < WithSocket
      # Next, it makes a copy of the client_hello field and copies the
      # legacy_session_id field from ClientHelloOuter. It then looks for an
      # "ech_outer_extensions" extension. If found, it replaces the extension
      # with the corresponding sequence of extensions in the
      # ClientHelloOuter. The server MUST abort the connection with an
      # "illegal_parameter" alert if any of the following are true:
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-5.1-10

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '5.1-10',
          [
            SpecCase.new(
              'accepts ECH and echoes the legacy_session_id of ClientHelloOuter, if EncodedClientHelloInner has an empty legacy_session_id in middlebox compatibility mode.',
              method(:validate_echo_outer_legacy_session_id)
            ),
            SpecCase.new(
              'accepts ECH and echoes the empty legacy_session_id, if ClientHelloOuter has an empty legacy_session_id without middlebox compatibility mode.',
              method(:validate_echo_empty_legacy_session_id)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_echo_outer_legacy_session_id(hostname, port, ech_config)
        Generic5_1_10.new.do_validate_echo_outer_legacy_session_id(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_echo_outer_legacy_session_id(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          # In compatibility mode (see Appendix D.4), this field MUST be
          # non-empty, so a client not offering a pre-TLS 1.3 session MUST
          # generate a new 32-byte value.
          #
          # https://datatracker.ietf.org/doc/html/rfc8446#section-4.1.2
          transcript, key_schedule, ch = send_ch_with_legacy_session_id(socket, hostname, ech_config, OpenSSL::Random.random_bytes(32))
          sh, = transcript[TTTLS13::SH]
          return Err.new('ServerHello.legacy_session_id_echo did not match ClientHelloOuter.legacy_session_id', message_stack) \
            unless sh.legacy_session_id_echo == ch.legacy_session_id

          validate_handshake(transcript, key_schedule)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_echo_empty_legacy_session_id(hostname, port, ech_config)
        Generic5_1_10.new.do_validate_echo_empty_legacy_session_id(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_echo_empty_legacy_session_id(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          # Otherwise, it MUST be set as a zero-length vector (i.e., a
          # zero-valued single byte length field).
          #
          # https://datatracker.ietf.org/doc/html/rfc8446#section-4.1.2
          transcript, key_schedule, = send_ch_with_legacy_session_id(socket, hostname, ech_config, '')
          sh, = transcript[TTTLS13::SH]
          return Err.new('ServerHello.legacy_session_id_echo was not empty', message_stack) \
            unless sh.legacy_session_id_echo.empty?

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
      def send_ch_with_legacy_session_id(socket, hostname, ech_config, legacy_session_id)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          legacy_session_id:,
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, inner, = TTTLS13::ECH.offer_ech(inner, ech_config, selector)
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
        return [transcript, key_schedule, ch] \
          unless sh.random[-8..] == key_schedule.accept_confirmation

        [TLS13Client.recv_server_handshake_messages(conn, transcript, key_schedule, @stack), key_schedule, ch]
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength
    end
  end
end
