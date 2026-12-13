module EchSpec
  class ECHConfigList
    include Enumerable

    # @param ech_configs [Array<ECHConfig>]
    def initialize(ech_configs)
      @ech_configs = ech_configs
    end

    def each(&)
      @ech_configs.each(&)
    end

    # @return [Boolean]
    def compliant?
      !compliant_ech_config.nil?
    end

    # https://datatracker.ietf.org/doc/html/rfc9849#section-9
    #
    # @return [ECHConfig | NilClass]
    def compliant_ech_config
      @ech_configs.find do |c|
        kconfig = c.echconfig_contents.key_config
        valid_kem_id = kconfig.kem_id.uint16 == HPKE::DHKEM_X25519_HKDF_SHA256
        valid_cipher_suite = kconfig.cipher_suites.any? do |cs|
          cs.kdf_id.uint16 == HPKE::HKDF_SHA256 && cs.aead_id.uint16 == HPKE::AES_128_GCM
        end

        valid_kem_id && valid_cipher_suite
      end
    end

    # https://datatracker.ietf.org/doc/html/rfc9849#section-4-11
    #
    # @return [ECHConfig | NilClass]
    def preferred_ech_config
      @ech_configs.first
    end
  end
end
