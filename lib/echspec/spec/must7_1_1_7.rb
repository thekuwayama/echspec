module EchSpec
  module Spec
    class Must7_1_1_7 < WithSocket
      # If the client-facing server rejected ECH, or if the first ClientHello
      # did not include an "encrypted_client_hello" extension, the client-
      # facing server proceeds with the connection as usual. The server does
      # not decrypt the second ClientHello's ECHClientHello.payload value, if
      # there is one. Moreover, if the server is configured with any
      # ECHConfigs, it MUST include the "encrypted_client_hello" extension in
      # its EncryptedExtensions with the "retry_configs" field set to one or
      # more ECHConfig structures with up-to-date keys, as described in
      # Section 7.1.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1.1-7

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1.1-7',
          [
            SpecCase.new(
              'MUST include the "encrypted_client_hello" extension in its EncryptedExtensions with the "retry_configs" field set to one or more ECHConfig, if it rejected ECH with HelloRetryRequest.',
              method(:validate_ee_retry_configs_after_hrr)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_ee_retry_configs_after_hrr(hostname, port, _)
        Must7_1_1_7.new.do_validate_ee_retry_configs_after_hrr(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ee_retry_configs_after_hrr(hostname, port)
        with_socket(hostname, port) do |socket|
          transcript, = TLS13Client.send_2nd_ch_with_greased_ech(socket, hostname, @stack)
          ee, = transcript[TTTLS13::EE]
          validate_ee_ech(ee)
        rescue ECHConfig::DecodeError
          Err.new('EncryptedExtensions "encrypted_client_hello" extension could not be decoded', message_stack)
        end
      end
    end
  end
end
