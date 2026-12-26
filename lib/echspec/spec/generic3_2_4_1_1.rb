module EchSpec
  module Spec
    class Generic3_2_4_1_1 < WithSocket
      # The server takes one of the following actions:
      #
      # 1. If it does not support ECH or cannot decrypt the extension, it
      #    completes the handshake with ClientHelloOuter. This is referred
      #    to as rejecting ECH.
      # 2. If it successfully decrypts the extension, it forwards the
      #    ClientHelloInner to the backend server, which completes the
      #    handshake. This is referred to as accepting ECH.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-3.2-4.1.1

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '3.2-4.1.1',
          [
            SpecCase.new(
              'accepts GREASE ECH and completes the handshake using ClientHelloOuter.',
              method(:validate_complete_handshake_with_ch_outer)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_complete_handshake_with_ch_outer(hostname, port, _)
        Generic3_2_4_1_1.new.do_validate_complete_handshake_with_ch_outer(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_complete_handshake_with_ch_outer(hostname, port)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = TLS13Client.send_ch_with_greased_ech(socket, hostname, @stack)
          do_validate_handshake_messages(transcript, key_schedule)
        end
      end
    end
  end
end
