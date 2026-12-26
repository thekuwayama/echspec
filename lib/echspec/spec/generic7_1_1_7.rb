module EchSpec
  module Spec
    class Generic7_1_1_7 < WithSocket
      # After sending or forwarding a HelloRetryRequest, the client-facing
      # server does not repeat the steps in Section 7.1 with the second
      # ClientHelloOuter. Instead, it continues with the ECHConfig selection
      # from the first ClientHelloOuter as follows:
      #
      # If the client-facing server rejected ECH, or if the first ClientHello
      # did not include an "encrypted_client_hello" extension, the client-
      # facing server proceeds with the connection as usual. The server does
      # not decrypt the second ClientHello's ECHClientHello.payload value, if
      # there is one.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1.1-7

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1.1-7',
          [
            SpecCase.new(
              'accepts GREASE ECH and completes the handshake using ClientHelloOuter, if it sent HelloRetryRequest.',
              method(:validate_complete_handshake_with_ch_outer_after_hrr)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param _ [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_complete_handshake_with_ch_outer_after_hrr(hostname, port, _)
        Generic7_1_1_7.new.do_validate_complete_handshake_with_ch_outer_after_hrr(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_complete_handshake_with_ch_outer_after_hrr(hostname, port)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = TLS13Client.send_2nd_ch_with_greased_ech(socket, hostname, @stack)
          do_validate_handshake_messages(transcript, key_schedule)
        end
      end
    end
  end
end
