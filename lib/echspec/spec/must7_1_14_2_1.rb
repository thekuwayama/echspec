module EchSpec
  module Spec
    class Must7_1_14_2_1 < WithSocket
      # Otherwise, if all candidate ECHConfig values fail to decrypt the
      # extension, the client-facing server MUST ignore the extension and
      # proceed with the connection using ClientHelloOuter with the following
      # modifications:
      #
      # * If the server is configured with any ECHConfigs, it MUST include
      #   the "encrypted_client_hello" extension in its EncryptedExtensions
      #   with the "retry_configs" field set to one or more ECHConfig
      #   structures with up-to-date keys. Servers MAY supply multiple
      #   ECHConfig values of different versions. This allows a server to
      #   support multiple versions at once.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1-14.2.1

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1-14.2.1',
          [
            SpecCase.new(
              'MUST include the "encrypted_client_hello" extension in its EncryptedExtensions with the "retry_configs" field set to one or more ECHConfig.',
              method(:validate_ee_retry_configs)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ee_retry_configs(hostname, port, _)
        Must7_1_14_2_1.new.do_validate_ee_retry_configs(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ee_retry_configs(hostname, port)
        with_socket(hostname, port) do |socket|
          transcript, = TLS13Client.send_ch_with_greased_ech(socket, hostname, @stack)
          ee, = transcript[TTTLS13::EE]
          validate_ee_ech(ee)
        rescue ECHConfig::DecodeError
          Err.new('EncryptedExtensions "encrypted_client_hello" extension could not be decoded', message_stack)
        end
      end
    end
  end
end
