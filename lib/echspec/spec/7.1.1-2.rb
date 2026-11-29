module EchSpec
  module Spec
    # rubocop: disable Metrics/ClassLength
    class Spec7_1_1_2 < WithSocket
      # If the client-facing server accepted ECH, it checks that the second
      # ClientHelloOuter also contains the "encrypted_client_hello"
      # extension. If not, it MUST abort the handshake with a
      # "missing_extension" alert. Otherwise, it checks that
      # ECHClientHello.cipher_suite and ECHClientHello.config_id are
      # unchanged, and that ECHClientHello.enc is empty. If not, it MUST
      # abort the handshake with an "illegal_parameter" alert.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1.1-2

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1.1-2',
          [
            SpecCase.new(
              'MUST abort with a "missing_extension" alert, if 2nd ClientHelloOuter does not contains the "encrypted_client_hello" extension.',
              method(:validate_2nd_ch_missing_ech)
            ),
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if 2nd ClientHelloOuter "encrypted_client_hello" enc is not empty.',
              method(:validate_2nd_ch_unchanged_ech)
            ),
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if 2nd ClientHelloOuter "encrypted_client_hello" config_id is changed.',
              method(:validate_2nd_ch_changed_config_id)
            ),
            SpecCase.new(
              'MUST abort with an "illegal_parameter" alert, if 2nd ClientHelloOuter "encrypted_client_hello" cipher_suite is changed.',
              method(:validate_2nd_ch_changed_cipher_suite)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_2nd_ch_missing_ech(hostname, port, ech_config)
        Spec7_1_1_2.new.do_validate_2nd_ch_missing_ech(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_2nd_ch_missing_ech(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_2nd_ch_missing_ech(socket, hostname, ech_config)
          return Err.new('did not send expected alert: missing_extension', message_stack) \
            unless Spec.expect_alert(recv, :missing_extension)

          Ok.new(nil)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_2nd_ch_unchanged_ech(hostname, port, ech_config)
        Spec7_1_1_2.new.do_validate_2nd_ch_unchanged_ech(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_2nd_ch_unchanged_ech(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_2nd_ch_unchanged_ech(socket, hostname, ech_config)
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
      def self.validate_2nd_ch_changed_config_id(hostname, port, ech_config)
        Spec7_1_1_2.new.do_validate_2nd_ch_changed_config_id(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_2nd_ch_changed_config_id(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_2nd_ch_changed_config_id(socket, hostname, ech_config)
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
      def self.validate_2nd_ch_changed_cipher_suite(hostname, port, ech_config)
        Spec7_1_1_2.new.do_validate_2nd_ch_changed_cipher_suite(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_2nd_ch_changed_cipher_suite(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_2nd_ch_changed_cipher_suite(socket, hostname, ech_config)
          return Err.new('did not send expected alert: illegal_parameter', message_stack) \
            unless Spec.expect_alert(recv, :illegal_parameter)

          Ok.new(nil)
        end
      end

      def send_2nd_ch_missing_ech(socket, hostname, ech_config)
        conn, _inner1, ch1, hrr, = TLS13Client.recv_hrr(socket, hostname, ech_config, @stack)
        # send 2nd ClientHello without ech
        new_exs = TLS13Client.gen_newch_extensions(ch1, hrr)
        new_exs.delete(TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO)
        ch = TTTLS13::Message::ClientHello.new(
          legacy_version: ch1.legacy_version,
          random: ch1.random,
          legacy_session_id: ch1.legacy_session_id,
          cipher_suites: ch1.cipher_suites,
          legacy_compression_methods: ch1.legacy_compression_methods,
          extensions: new_exs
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
        if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
          recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
          @stack << recv
        end
        recv
      end

      def send_2nd_ch_unchanged_ech(socket, hostname, ech_config)
        conn, inner1, ch1, hrr, = TLS13Client.recv_hrr(socket, hostname, ech_config, @stack)
        # send 2nd ClientHello with unchanged ech
        new_exs = TLS13Client.gen_newch_extensions(ch1, hrr)
        new_exs[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO] =
          ch1.extensions[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO]
        ch = TTTLS13::Message::ClientHello.new(
          legacy_version: ch1.legacy_version,
          random: ch1.random,
          legacy_session_id: ch1.legacy_session_id,
          cipher_suites: ch1.cipher_suites,
          legacy_compression_methods: ch1.legacy_compression_methods,
          extensions: new_exs
        )
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << inner1
        @stack << ch

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv
        if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
          recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
          @stack << recv
        end
        recv
      end

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_2nd_ch_changed_config_id(socket, hostname, ech_config)
        conn, inner1, ch1, hrr, = TLS13Client.recv_hrr(socket, hostname, ech_config, @stack)
        # send 2nd ClientHello with changed config_id
        ech1 = ch1.extensions[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO]
        new_exs = TLS13Client.gen_newch_extensions(ch1, hrr)
        new_exs[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO] =
          TTTLS13::Message::Extension::ECHClientHello.new_outer(
            cipher_suite: ech1.cipher_suite,
            config_id: (ech1.config_id + 1) % 256,
            enc: '',
            payload: ech1.payload
          )
        ch = TTTLS13::Message::ClientHello.new(
          legacy_version: ch1.legacy_version,
          random: ch1.random,
          legacy_session_id: ch1.legacy_session_id,
          cipher_suites: ch1.cipher_suites,
          legacy_compression_methods: ch1.legacy_compression_methods,
          extensions: new_exs
        )
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << inner1
        @stack << ch

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv
        if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
          recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
          @stack << recv
        end
        recv
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_2nd_ch_changed_cipher_suite(socket, hostname, ech_config)
        conn, inner1, ch1, hrr, = TLS13Client.recv_hrr(socket, hostname, ech_config, @stack)
        # send 2nd ClientHello with changed cipher_suite
        ech1 = ch1.extensions[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO]
        aead_id = ech1.cipher_suite.aead_id.uint16 == HPKE::AES_128_GCM ? HPKE::AES_256_GCM : HPKE::AES_128_GCM
        new_exs = TLS13Client.gen_newch_extensions(ch1, hrr)
        new_exs[TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO] =
          TTTLS13::Message::Extension::ECHClientHello.new_outer(
            cipher_suite: ECHConfig::ECHConfigContents::HpkeKeyConfig::HpkeSymmetricCipherSuite.new(
              ech1.cipher_suite.kdf_id,
              ECHConfig::ECHConfigContents::HpkeKeyConfig::HpkeSymmetricCipherSuite::HpkeAeadId.new(aead_id)
            ),
            config_id: ech1.config_id,
            enc: '',
            payload: ech1.payload
          )
        ch = TTTLS13::Message::ClientHello.new(
          legacy_version: ch1.legacy_version,
          random: ch1.random,
          legacy_session_id: ch1.legacy_session_id,
          cipher_suites: ch1.cipher_suites,
          legacy_compression_methods: ch1.legacy_compression_methods,
          extensions: new_exs
        )
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << inner1
        @stack << ch

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << recv
        if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
          recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
          @stack << recv
        end
        recv
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength
    end
    # rubocop: enable Metrics/ClassLength
  end
end
