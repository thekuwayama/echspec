module EchSpec
  module Spec
    class Generic3_2_4_1_1 < WithSocket
      # The server takes one of the following actions:
      #
      # 1. If it does not support ECH or cannot decrypt the extension, it
      #    completes the handshake with ClientHelloOuter. This is referred
      #    to as rejecting ECH.
      # 2. If it successfully decrypts the extension, it forwards the
      #    ClientHelloInner to the backend server, which completes the
      #    handshake. This is referred to as accepting ECH.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-3.2-4.1.1

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '3.2-4.1.1',
          [
            SpecCase.new(
              'accepts GREASE ECH and completes the handshake using ClientHelloOuter.',
              method(:validate_complete_handshake_with_ch_outer)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_complete_handshake_with_ch_outer(hostname, port, _)
        Generic3_2_4_1_1.new.do_validate_complete_handshake_with_ch_outer(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_complete_handshake_with_ch_outer(hostname, port)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_greased_ech(socket, hostname)
          do_validate_handshake_messages(transcript, key_schedule)
        end
      end

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch_with_greased_ech(socket, hostname)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )
        @stack << inner

        ch = TTTLS13::ECH.new_greased_ch(inner, TTTLS13::ECH.new_grease_ech)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << ch

        transcript = TTTLS13::Transcript.new
        transcript[TTTLS13::CH] = [ch, ch.serialize]
        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv
        raise Error::MissingHandshakeMessageError, 'ServerHello' \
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
        [TLS13Client.recv_server_handshake_messages(conn, transcript, key_schedule, @stack), key_schedule]
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength
    end
  end
end
