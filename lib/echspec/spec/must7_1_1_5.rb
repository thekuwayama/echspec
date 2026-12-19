module EchSpec
  module Spec
    class Must7_1_1_5 < WithSocket
      # ClientHelloOuterAAD is computed as described in Section 5.2, but
      # using the second ClientHelloOuter. If decryption fails, the client-
      # facing server MUST abort the handshake with a "decrypt_error" alert.
      # Otherwise, it reconstructs the second ClientHelloInner from the new
      # EncodedClientHelloInner as described in Section 5.1, using the second
      # ClientHelloOuter for any referenced extensions.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-7.1.1-5

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '7.1.1-5',
          [
            SpecCase.new(
              'MUST abort with a "decrypt_error" alert, if fails to decrypt 2nd ClientHelloOuter.',
              method(:validate_undecryptable_2nd_ch_outer)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_undecryptable_2nd_ch_outer(hostname, port, ech_config)
        Must7_1_1_5.new.do_validate_undecryptable_2nd_ch_outer(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_undecryptable_2nd_ch_outer(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          recv = send_2nd_ch_with_undecryptable_ech(socket, hostname, ech_config)
          return Err.new('did not send expected alert: decrypt_error', message_stack) \
            unless Spec.expect_alert(recv, :decrypt_error)

          Ok.new(nil)
        end
      end

      def send_2nd_ch_with_undecryptable_ech(socket, hostname, ech_config)
        conn, inner1, _ch1, hrr, ech_state = TLS13Client.recv_hrr(socket, hostname, ech_config, @stack)
        # send 2nd ClientHello with undecryptable ech
        new_exs, = TLS13Client.gen_newch_extensions(inner1, hrr)
        inner = TTTLS13::Message::ClientHello.new(
          legacy_version: inner1.legacy_version,
          random: inner1.random,
          legacy_session_id: inner1.legacy_session_id,
          cipher_suites: inner1.cipher_suites,
          legacy_compression_methods: inner1.legacy_compression_methods,
          extensions: new_exs
        )
        ech_state.ctx.seal('', "\x00") # invalidly increment of the sequence number
        ch, inner = TTTLS13::ECH.offer_new_ech(inner, ech_state)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << inner
        @stack << ch

        conn.recv_message_skipping_ccs(TTTLS13::Cryptograph::Passer.new, @stack)
      end
    end
  end
end
