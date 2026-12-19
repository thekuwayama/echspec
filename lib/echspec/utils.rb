module EchSpec
  module Refinements
    refine String do
      def indent
        "\t#{self}"
      end

      def colorize(code)
        "\e[#{code}m#{self}\e[0m"
      end

      def red
        colorize(31)
      end

      def green
        colorize(32)
      end

      def yellow
        colorize(33)
      end

      def to_camel
        gsub(/(?:^|_)(.)/) { Regexp.last_match(1).upcase }
      end
    end

    refine ::ECHConfigList do
      # @return [Array<ECHConfig>]
      def to_a
        @echconfigs
      end

      # @return [Boolean]
      def compliant?
        !compliant_ech_config.nil?
      end

      # https://datatracker.ietf.org/doc/html/rfc9849#section-9
      #
      # @return [ECHConfig | NilClass]
      def compliant_ech_config
        @echconfigs.find do |c|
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
        @echconfigs.first
      end
    end
  end
end
