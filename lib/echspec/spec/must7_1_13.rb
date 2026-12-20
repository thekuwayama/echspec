module EchSpec
  module Spec
    class Must7_1_13 < WithSocket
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
              'MUST ignore the extension and proceed with the connection using ClientHelloOuter, if it receives a GREASE "encrypted_client_hello" extension.',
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
        Must7_1_13.new.do_validate_proceed_with_ch_outer(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_proceed_with_ch_outer(hostname, port)
        with_socket(hostname, port) do |socket|
          TLS13Client.send_ch_with_greased_ech(socket, hostname, @stack)
          Ok.new(nil)
        end
      end
    end
  end
end
