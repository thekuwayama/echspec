module EchSpec
  module Spec
    class Spec7_5 < WithSocket
      # In shared mode, a server plays both roles, first decrypting the
      # ClientHelloOuter and then using the contents of the
      # ClientHelloInner. A shared mode server which receives a ClientHello
      # with ECHClientHello.type of inner MUST abort with an
      # "illegal_parameter" alert, because such a ClientHello should never be
      # received directly from the network.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7-5

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7-5',
          [
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if ClientHello is received with ECHClientHello.type of inner directly from the network.',
              method(:validate_ch_with_inner_ech_type)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ch_with_inner_ech_type(hostname, port, _)
        Spec7_5.new.do_validate_ch_with_inner_ech_type(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ch_with_inner_ech_type(hostname, port)
        with_socket(hostname, port) do |socket|
          recv = send_ch_with_inner_ech_type(socket, hostname)
          return Err.new('did not send expected alert: illegal_parameter', message_stack) \
            unless Spec.expect_alert(recv, :illegal_parameter)

          Ok.new(nil)
        end
      end

      # @param socket [TCPSocket]
      # @param hostname [String]
      #
      # @return [TTTLS13::Message::Record]
      def send_ch_with_inner_ech_type(socket, hostname)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # ClientHello with ECHClientHello.type of inner, without encryption
        ch = TTTLS13::Message::ClientHello.new(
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

        recv
      end
    end
  end
end
