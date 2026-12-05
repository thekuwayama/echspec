module EchSpec
  module Spec
    class Generic3_2_4_2_1 < WithSocket
      # The server takes one of the following actions:
      #
      # 1. If it does not support ECH or cannot decrypt the extension, it
      #    completes the handshake with ClientHelloOuter. This is referred
      #    to as rejecting ECH.
      # 2. If it successfully decrypts the extension, it forwards the
      #    ClientHelloInner to the backend server, which completes the
      #    handshake. This is referred to as accepting ECH.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-3.2-4.2.1

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '3.2-4.2.1',
          [
            SpecCase.new(
              'accepts ECH and completes the handshake using ClientHelloInner.',
              method(:validate_complete_handshake)
            ),
            SpecCase.new(
              'accepts ECH and completes the handshake using ClientHelloInner, if it sent HelloRetryRequest.',
              method(:validate_complete_handshake_after_hrr)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_complete_handshake(hostname, port, ech_config)
        Generic3_2_4_2_1.new.do_validate_complete_handshake(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_complete_handshake(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch(socket, hostname, ech_config)
          validate_handshake(transcript, key_schedule)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_complete_handshake_after_hrr(hostname, port, ech_config)
        Generic3_2_4_2_1.new.do_validate_complete_handshake_after_hrr(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_complete_handshake_after_hrr(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_2nd_ch_after_hrr(socket, hostname, ech_config)
          validate_handshake(transcript, key_schedule)
        end
      end

      # @param transcript [TTTLS13::Transcript]
      # @param key_schedule [TTTLS13::KeySchedule | NilClass]
      #
      # @return [EchSpec::Ok | Err]
      def validate_handshake(transcript, key_schedule)
        return Err.new('did not send expected handshake message: ServerHello', message_stack) \
          unless transcript.include?(TTTLS13::SH)

        sh, = transcript[TTTLS13::SH]
        return Err.new('the last 8 bytes of ServerHello.random did not match accept_confirmation', message_stack) \
          unless sh.random[-8..] == key_schedule.accept_confirmation

        validate_server_handshake_messages(transcript, key_schedule)
      end

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch(socket, hostname, ech_config)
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
        ch, inner, = TTTLS13::Ech.offer_ech(inner, ech_config, selector)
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
          if recv.is_a?(TTTLS13::Message::ServerHello) && recv.hrr?
        return [transcript, nil] unless recv.is_a?(TTTLS13::Message::ServerHello)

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

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_2nd_ch_after_hrr(socket, hostname, ech_config)
        conn, inner1, _ch1, hrr, ech_state = TLS13Client.recv_hrr(socket, hostname, ech_config, @stack)
        transcript = TTTLS13::Transcript.new
        transcript[TTTLS13::CH1] = [inner1, inner1.serialize]
        transcript[TTTLS13::HRR] = [hrr, hrr.serialize]
        # shared_secret is not used to compute hrr_accept_confirmation
        key_schedule = TTTLS13::KeySchedule.new(
          shared_secret: nil,
          cipher_suite: hrr.cipher_suite,
          transcript:
        )
        ex = hrr.extensions[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO]
        raise Error::BeforeTargetSituationError, 'HelloRetryRequest did not confirm ECH acceptance' \
          if ex.nil? || ex.confirmation != key_schedule.hrr_accept_confirmation

        # send 2nd ClientHello; ClientHelloInner2 is based on ClientHelloInner1,
        # and its "encrypted_client_hello" extension of type inner is left
        # unmodified.
        new_exs, shared_secret = TLS13Client.gen_newch_extensions(inner1, hrr)
        inner2 = TTTLS13::Message::ClientHello.new(
          legacy_version: inner1.legacy_version,
          random: inner1.random,
          legacy_session_id: inner1.legacy_session_id,
          cipher_suites: inner1.cipher_suites,
          legacy_compression_methods: inner1.legacy_compression_methods,
          extensions: new_exs
        )
        ch, inner2 = TTTLS13::Ech.offer_new_ech(inner2, ech_state)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << inner2
        @stack << ch

        transcript[TTTLS13::CH] = [inner2, inner2.serialize]
        recv = conn.recv_message_skipping_ccs(TTTLS13::Cryptograph::Passer.new, @stack)
        return [transcript, nil] unless recv.is_a?(TTTLS13::Message::ServerHello) && !recv.hrr?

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
    end
  end
end
