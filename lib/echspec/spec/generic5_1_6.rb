module EchSpec
  module Spec
    class Generic5_1_6 < WithSocket
      # OuterExtensions contains a list of the removed ExtensionType values.
      # Each value references the matching extension in ClientHelloOuter. The
      # values MUST be ordered contiguously in ClientHelloInner, and the
      # "ech_outer_extensions" extension MUST be inserted in the
      # corresponding position in EncodedClientHelloInner. Additionally, the
      # extensions MUST appear in ClientHelloOuter in the same relative
      # order. However, there is no requirement that they be contiguous. For
      # example, OuterExtensions may contain extensions A, B, and C, while
      # ClientHelloOuter contains extensions A, D, B, C, E, and F.
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-5.1-6

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '5.1-6',
          [
            SpecCase.new(
              'accepts ECH and completes the handshake, if OuterExtensions references "supported_groups" and "key_share", which are contiguous in ClientHelloOuter.',
              method(:validate_multiple_outer_extensions)
            ),
            SpecCase.new(
              'accepts ECH and completes the handshake, if OuterExtensions references "supported_groups" and "key_share", which are not contiguous in ClientHelloOuter.',
              method(:validate_not_contiguous_outer_extensions)
            )
          ]
        )
      end

      # E: supported_groups, F: key_share
      # - EncodedClientHelloInner: [A B C D ech_outer_extensions[E F]]
      # - ClientHelloOuter:        [A B C D E F]
      #
      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_multiple_outer_extensions(hostname, port, ech_config)
        Generic5_1_6.new.do_validate_multiple_outer_extensions(hostname, port, ech_config, TTTLS13::ECH)
      end

      # C: signature_algorithms, E: supported_groups, F: key_share
      # - EncodedClientHelloInner: [A B C D ech_outer_extensions[E F]]
      # - ClientHelloOuter:        [A B D E C F]
      #
      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_not_contiguous_outer_extensions(hostname, port, ech_config)
        Generic5_1_6.new.do_validate_multiple_outer_extensions(hostname, port, ech_config, NotContiguousECH)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      # @param ech [TTTLS13::ECH]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_multiple_outer_extensions(hostname, port, ech_config, ech)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_multiple_outer_extensions(socket, hostname, ech_config, ech)
          validate_handshake(transcript, key_schedule)
        end
      end

      # @param transcript [TTTLS13::Transcript]
      # @param key_schedule [TTTLS13::KeySchedule]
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
      def send_ch_with_multiple_outer_extensions(socket, hostname, ech_config, ech)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        exs = MultipleOuterExtensions.new(exs.values)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, inner, = ech.offer_ech(inner, ech_config, selector)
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

      class MultipleOuterExtensions < TTTLS13::Message::Extensions
        # @param _ [Array<TTTLS13::Message::ExtensionType>]
        #
        # @return [TTTLS13::Message::Extensions] for EncodedClientHelloInner
        def remove_and_replace!(_)
          outer_extensions = [
            TTTLS13::Message::ExtensionType::SUPPORTED_GROUPS,
            TTTLS13::Message::ExtensionType::KEY_SHARE
          ]
          tmp1 = filter { |k, _| !outer_extensions.include?(k) }
          tmp2 = filter { |k, _| outer_extensions.include?(k) }

          clear
          replaced = TTTLS13::Message::Extensions.new

          tmp1.each_value { |v| self << v; replaced << v }
          tmp2.each_value { |v| self << v }
          replaced << TTTLS13::Message::Extension::ECHOuterExtensions.new(tmp2.keys)
          replaced
        end
      end

      NotContiguousECH = TTTLS13::ECH.dup
      module NotContiguousECH
        singleton_class.prepend(
          Module.new do
            # rubocop: disable Metrics/ParameterLists
            def new_ch_outer_aad(inner,
                                 cipher_suite,
                                 config_id,
                                 enc,
                                 payload_len,
                                 server_name)
              aad = super
              # signature_algorithms is between supported_groups and key_share in ClientHelloOuter
              not_contiguous = [
                TTTLS13::Message::ExtensionType::SUPPORTED_GROUPS,
                TTTLS13::Message::ExtensionType::SIGNATURE_ALGORITHMS,
                TTTLS13::Message::ExtensionType::KEY_SHARE
              ]
              not_contiguous.map { |t| aad.extensions.delete(t) }.each { |ex| aad.extensions << ex }
              aad
            end
            # rubocop: enable Metrics/ParameterLists
          end
        )
      end
    end
  end
end
