module EchSpec
  module Spec
    class Spec7_1_11 < WithSocket
      # Upon determining the ClientHelloInner, the client-facing server
      # checks that the message includes a well-formed
      # "encrypted_client_hello" extension of type inner and that it does not
      # offer TLS 1.2 or below. If either of these checks fails, the client-
      # facing server MUST abort with an "illegal_parameter" alert.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1-11

      # @return [SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1-11',
          [
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if ClientHelloInner offers TLS 1.2 or below.',
              method(:validate_ech_with_tls12)
            ),
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if ClientHelloInner does not contain the "encrypted_client_hello" extension.',
              method(:validate_ch_inner_without_ech)
            ),
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if ClientHelloInner contains the "encrypted_client_hello" extension of type outer.',
              method(:validate_ch_inner_with_outer_ech)
            ),
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if ClientHelloInner contains the "encrypted_client_hello" extension of type inner that is not well-formed.',
              method(:validate_ch_inner_with_malformed_ech)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ech_with_tls12(hostname, port, ech_config)
        Spec7_1_11.new.do_validate_ech_with_tls12(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ech_with_tls12(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_ch_ech_with_tls12(socket, hostname, ech_config)
          return Err.new('did not send expected alert: illegal_parameter', message_stack) \
            unless Spec.expect_alert(recv, :illegal_parameter)

          Ok.new(nil)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ch_inner_without_ech(hostname, port, ech_config)
        Spec7_1_11.new.do_validate_ch_inner_without_ech(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ch_inner_without_ech(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_ch_inner_without_ech(socket, hostname, ech_config)
          return Err.new('did not send expected alert: illegal_parameter', message_stack) \
            unless Spec.expect_alert(recv, :illegal_parameter)

          Ok.new(nil)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ch_inner_with_outer_ech(hostname, port, ech_config)
        Spec7_1_11.new.do_validate_ch_inner_with_outer_ech(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ch_inner_with_outer_ech(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_ch_inner_with_outer_ech(socket, hostname, ech_config)
          return Err.new('did not send expected alert: illegal_parameter', message_stack) \
            unless Spec.expect_alert(recv, :illegal_parameter)

          Ok.new(nil)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ch_inner_with_malformed_ech(hostname, port, ech_config)
        Spec7_1_11.new.do_validate_ch_inner_with_malformed_ech(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ch_inner_with_malformed_ech(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_ch_inner_with_malformed_ech(socket, hostname, ech_config)
          return Err.new('did not send expected alert: illegal_parameter', message_stack) \
            unless Spec.expect_alert(recv, :illegal_parameter)

          Ok.new(nil)
        end
      end

      # rubocop: disable Metrics/MethodLength
      def send_ch_ech_with_tls12(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # supported_versions: only TLS 1.2
        versions = TTTLS13::Message::Extension::SupportedVersions.new(
          msg_type: TTTLS13::Message::HandshakeType::CLIENT_HELLO,
          versions: [TTTLS13::Message::ProtocolVersion::TLS_1_2]
        )
        exs[TTTLS13::Message::ExtensionType::SUPPORTED_VERSIONS] = versions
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

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv

        recv
      end
      # rubocop: enable Metrics/MethodLength

      def send_ch_inner_without_ech(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # ClientHelloInner without "encrypted_client_hello"
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(
            [
              TTTLS13::CipherSuite::TLS_AES_256_GCM_SHA384,
              TTTLS13::CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
              TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256
            ]
          ),
          extensions: exs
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

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv

        recv
      end

      def send_ch_inner_with_outer_ech(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        # ClientHelloInner with "encrypted_client_hello" of type outer
        outer_ech = TTTLS13::Ech.new_grease_ech
        exs, = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(
            [
              TTTLS13::CipherSuite::TLS_AES_256_GCM_SHA384,
              TTTLS13::CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
              TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256
            ]
          ),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => outer_ech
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

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv

        recv
      end

      def send_ch_inner_with_malformed_ech(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = MalformedInnerEch.new(TTTLS13::Ech.new_grease_ech)
        exs, = TLS13Client.gen_ch_extensions(hostname)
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

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv

        recv
      end

      # The well-formed ECHClientHello has no fields after type inner:
      #
      #     struct {
      #        ECHClientHelloType type;
      #        select (ECHClientHello.type) {
      #            case outer:
      #                HpkeSymmetricCipherSuite cipher_suite;
      #                uint8 config_id;
      #                opaque enc<0..2^16-1>;
      #                opaque payload<1..2^16-1>;
      #            case inner:
      #                Empty;
      #        };
      #     } ECHClientHello;
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-5
      class MalformedInnerEch < TTTLS13::Message::Extension::ECHClientHello
        using TTTLS13::Refinements

        # @param ech [TTTLS13::Message::Extension::ECHClientHello] of type outer; its fields follow type inner
        def initialize(ech)
          super(
            type: TTTLS13::Message::Extension::ECHClientHelloType::INNER,
            cipher_suite: ech.cipher_suite,
            config_id: ech.config_id,
            enc: ech.enc,
            payload: ech.payload
          )
        end

        def serialize
          binary = @type + @cipher_suite.encode + @config_id.to_uint8 \
                   + @enc.prefix_uint16_length + @payload.prefix_uint16_length

          @extension_type + binary.prefix_uint16_length
        end
      end
    end
  end
end
