module EchSpec
  module Spec
    class Generic4_11 < WithSocket
      # The ECHConfigList structure contains one or more ECHConfig structures
      # in decreasing order of preference. This allows a server to support
      # multiple versions of ECH and multiple sets of ECH parameters.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-4-11

      @section = '4-11'
      @description = 'accepts ECH and completes the handshake with each ECHConfig in ECHConfigList and each HpkeSymmetricCipherSuite it offers.'
      class << self
        attr_reader :description, :section
      end

      SUPPORTED_KEM_IDS = [
        HPKE::DHKEM_P256_HKDF_SHA256,
        HPKE::DHKEM_P384_HKDF_SHA384,
        HPKE::DHKEM_P521_HKDF_SHA512,
        HPKE::DHKEM_X25519_HKDF_SHA256,
        HPKE::DHKEM_X448_HKDF_SHA512
      ].freeze
      SUPPORTED_KDF_IDS = [HPKE::HKDF_SHA256, HPKE::HKDF_SHA384, HPKE::HKDF_SHA512].freeze
      SUPPORTED_AEAD_IDS = [HPKE::AES_128_GCM, HPKE::AES_256_GCM, HPKE::CHACHA20_POLY1305].freeze

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_configs [ECHConfigList]
      #
      # @return [EchSpec::Ok | Err]
      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/CyclomaticComplexity
      # rubocop: disable Metrics/PerceivedComplexity
      def self.validate_each_ech_config_and_cipher_suite(hostname, port, ech_configs)
        pairs = ech_configs.filter { |c| c.version == "\xfe\x0d".b && SUPPORTED_KEM_IDS.include?(c.echconfig_contents.key_config.kem_id.uint16) }
                           .flat_map do |c|
                             c.echconfig_contents.key_config.cipher_suites
                              .filter { |cs| SUPPORTED_KDF_IDS.include?(cs.kdf_id.uint16) && SUPPORTED_AEAD_IDS.include?(cs.aead_id.uint16) }
                              .map { |cs| [c, cs] }
                           end
        return Err.new('ECHConfigList did not include any pair of ECHConfig and HpkeSymmetricCipherSuite that echspec supports', nil) \
          if pairs.empty?

        pairs.each do |ech_config, cipher_suite|
          result = Generic4_11.new.do_validate_ech_config_and_cipher_suite(hostname, port, ech_config, cipher_suite)
          next if result.is_a?(Ok)

          details = format(
            '%<details>s (config_id: %<config_id>d, kdf_id: 0x%<kdf_id>04x, aead_id: 0x%<aead_id>04x)',
            details: result.details,
            config_id: ech_config.echconfig_contents.key_config.config_id,
            kdf_id: cipher_suite.kdf_id.uint16,
            aead_id: cipher_suite.aead_id.uint16
          )
          return Err.new(details, result.message_stack)
        end

        Ok.new(nil)
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/CyclomaticComplexity
      # rubocop: enable Metrics/PerceivedComplexity

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      # @param cipher_suite [HpkeSymmetricCipherSuite]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ech_config_and_cipher_suite(hostname, port, ech_config, cipher_suite)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_cipher_suite(socket, hostname, ech_config, cipher_suite)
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
      def send_ch_with_cipher_suite(socket, hostname, ech_config, cipher_suite)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |_| cipher_suite }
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
    end
  end
end
