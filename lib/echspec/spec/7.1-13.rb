module EchSpec
  module Spec
    class Spec7_1_13 < WithSocket
      # Otherwise, if all candidate ECHConfig values fail to decrypt the
      # extension, the client-facing server MUST ignore the extension and
      # proceed with the connection using ClientHelloOuter with the following
      # modifications:
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1-13

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1-13',
          [
            SpecCase.new(
              'MUST ignore the extension and proceed with the connection using ClientHelloOuter, if it fails to decrypt the "encrypted_client_hello" extension.',
              method(:validate_proceed_with_ch_outer)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_proceed_with_ch_outer(hostname, port, _)
        Spec7_1_13.new.do_validate_proceed_with_ch_outer(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_proceed_with_ch_outer(hostname, port)
        with_socket(hostname, port) do |socket|
          recv = send_ch_with_greased_ech(socket, hostname)
          return Err.new('did not proceed with the connection using ClientHelloOuter', message_stack) \
            unless recv.is_a?(TTTLS13::Message::EncryptedExtensions)

          Ok.new(nil)
        end
      end

      # @param socket [TCPSocket]
      # @param hostname [String]
      #
      # @raise [EchSpec::Error::BeforeTargetSituationError]
      #
      # @return [TTTLS13::Message::$Object]
      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch_with_greased_ech(socket, hostname)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(
            [
              TTTLS13::CipherSuite::TLS_AES_256_GCM_SHA384,
              TTTLS13::CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
              TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256
            ]
          ),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )
        @stack << inner

        ch = TTTLS13::Ech.new_greased_ch(inner, TTTLS13::Ech.new_grease_ech)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << ch

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv
        raise Error::BeforeTargetSituationError, 'not received ServerHello' \
          if recv.is_a?(TTTLS13::Message::ServerHello) && recv.hrr?
        return recv unless recv.is_a?(TTTLS13::Message::ServerHello)

        # derive the handshake keys from ClientHelloOuter
        transcript = TTTLS13::Transcript.new
        transcript[TTTLS13::CH] = [ch, ch.serialize]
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
        hs_rcipher = TTTLS13::Endpoint.gen_cipher(
          sh.cipher_suite,
          key_schedule.server_handshake_write_key,
          key_schedule.server_handshake_write_iv
        )
        conn.recv_message_skipping_ccs(hs_rcipher, @stack)
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength
    end
  end
end
