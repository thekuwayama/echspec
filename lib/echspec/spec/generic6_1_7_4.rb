module EchSpec
  module Spec
    # rubocop: disable Metrics/ClassLength
    class Generic6_1_7_4 < WithSocket
      # Next, it constructs a partial ClientHelloOuterAAD as it does a
      # standard ClientHello, with the exception of the following rules:
      #
      # * It MAY copy any other field from the ClientHelloInner except
      #   ClientHelloInner.random. Instead, it MUST generate a fresh
      #   ClientHelloOuter.random using a secure random number generator. (See
      #   Section 10.12.1.)
      #
      # https://datatracker.ietf.org/doc/html/rfc9849#section-6.1-7.4

      # @return [EchSpec::SpecGroup]
      def self.spec_group
        SpecGroup.new(
          '6.1-7.4',
          [
            SpecCase.new(
              'accepts ECH and selects secp256r1, if ClientHelloInner offers only secp256r1 and ClientHelloOuter offers only X25519.',
              method(:validate_inner_key_share)
            ),
            SpecCase.new(
              'accepts ECH and selects TLS_AES_128_GCM_SHA256, if ClientHelloInner offers only TLS_AES_128_GCM_SHA256 and ClientHelloOuter offers only TLS_AES_256_GCM_SHA384.',
              method(:validate_inner_cipher_suites)
            ),
            SpecCase.new(
              'accepts ECH and selects "http/1.1", if ClientHelloInner offers only "http/1.1" and ClientHelloOuter offers only "h2".',
              method(:validate_inner_alpn)
            )
          ]
        )
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_inner_key_share(hostname, port, ech_config)
        Generic6_1_7_4.new.do_validate_inner_key_share(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_inner_key_share(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_different_key_share(socket, hostname, ech_config)
          sh, = transcript[TTTLS13::SH]
          kse = sh.extensions[TTTLS13::Message::ExtensionType::KEY_SHARE]
                  .key_share_entry.first
          return Err.new('ServerHello "key_share" did not select secp256r1', message_stack) \
            unless kse.group == TTTLS13::NamedGroup::SECP256R1

          validate_handshake(transcript, key_schedule)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_inner_cipher_suites(hostname, port, ech_config)
        Generic6_1_7_4.new.do_validate_inner_cipher_suites(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_inner_cipher_suites(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_different_cipher_suites(socket, hostname, ech_config)
          sh, = transcript[TTTLS13::SH]
          return Err.new('ServerHello.cipher_suite was not TLS_AES_128_GCM_SHA256', message_stack) \
            unless sh.cipher_suite == TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256

          validate_handshake(transcript, key_schedule)
        end
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def self.validate_inner_alpn(hostname, port, ech_config)
        Generic6_1_7_4.new.do_validate_inner_alpn(hostname, port, ech_config)
      end

      # @param hostname [String]
      # @param port [Integer]
      # @param ech_config [ECHConfig]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_inner_alpn(hostname, port, ech_config)
        with_socket(hostname, port) do |socket|
          transcript, key_schedule = send_ch_with_different_alpn(socket, hostname, ech_config)
          result = validate_handshake(transcript, key_schedule)
          return result if result.is_a?(Err)

          ee, = transcript[TTTLS13::EE]
          alpn = ee.extensions[TTTLS13::Message::ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION]
          return Err.new('EncryptedExtensions did not include "application_layer_protocol_negotiation" extension', message_stack) \
            if alpn.nil?

          return Err.new('EncryptedExtensions "application_layer_protocol_negotiation" did not select "http/1.1"', message_stack) \
            unless alpn.protocol_name_list == ['http/1.1']

          Ok.new(nil)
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
      def send_ch_with_different_key_share(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # ClientHelloInner offers only secp256r1
        groups = [TTTLS13::NamedGroup::SECP256R1]
        exs[TTTLS13::Message::ExtensionType::SUPPORTED_GROUPS] = \
          TTTLS13::Message::Extension::SupportedGroups.new(groups)
        key_share, shared_secret = TTTLS13::Message::Extension::KeyShare.gen_ch_key_share(groups)
        exs[TTTLS13::Message::ExtensionType::KEY_SHARE] = key_share
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, inner, = DifferentKeyShareECH.offer_ech(inner, ech_config, selector)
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
        return [transcript, nil] unless kse.group == TTTLS13::NamedGroup::SECP256R1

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

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch_with_different_cipher_suites(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        # ClientHelloInner offers only TLS_AES_128_GCM_SHA256
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new([TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256]),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, inner, = DifferentCipherSuitesECH.offer_ech(inner, ech_config, selector)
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
        return [transcript, nil] unless sh.cipher_suite == TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256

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

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch_with_different_alpn(socket, hostname, ech_config)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        # ClientHelloInner offers only http/1.1
        exs << TTTLS13::Message::Extension::Alpn.new(['http/1.1'])
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, inner, = DifferentAlpnECH.offer_ech(inner, ech_config, selector)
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

      DifferentKeyShareECH = TTTLS13::ECH.dup
      module DifferentKeyShareECH
        singleton_class.prepend(
          Module.new do
            # @param inner [TTTLS13::Message::ClientHello]
            # @param maximum_name_length [Integer]
            # @param _ [TTTLS13::Message::Extensions]
            #
            # @return [String] EncodedClientHelloInner
            def encode_ch_inner(inner, maximum_name_length, _)
              super(inner, maximum_name_length, inner.extensions)
            end

            # rubocop: disable Metrics/ParameterLists
            def new_ch_outer_aad(inner,
                                 cipher_suite,
                                 config_id,
                                 enc,
                                 payload_len,
                                 server_name)
              aad = super
              # ClientHelloOuter offers only X25519
              groups = [TTTLS13::NamedGroup::X25519]
              key_share, = TTTLS13::Message::Extension::KeyShare.gen_ch_key_share(groups)
              TTTLS13::Message::ClientHello.new(
                legacy_version: aad.legacy_version,
                legacy_session_id: aad.legacy_session_id,
                cipher_suites: aad.cipher_suites,
                legacy_compression_methods: aad.legacy_compression_methods,
                extensions: aad.extensions.merge(
                  TTTLS13::Message::ExtensionType::SUPPORTED_GROUPS => \
                    TTTLS13::Message::Extension::SupportedGroups.new(groups),
                  TTTLS13::Message::ExtensionType::KEY_SHARE => key_share
                )
              )
            end
            # rubocop: enable Metrics/ParameterLists
          end
        )
      end

      DifferentCipherSuitesECH = TTTLS13::ECH.dup
      module DifferentCipherSuitesECH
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
              # ClientHelloOuter offers only TLS_AES_256_GCM_SHA384
              TTTLS13::Message::ClientHello.new(
                legacy_version: aad.legacy_version,
                legacy_session_id: aad.legacy_session_id,
                cipher_suites: TTTLS13::CipherSuites.new([TTTLS13::CipherSuite::TLS_AES_256_GCM_SHA384]),
                legacy_compression_methods: aad.legacy_compression_methods,
                extensions: aad.extensions
              )
            end
            # rubocop: enable Metrics/ParameterLists
          end
        )
      end

      DifferentAlpnECH = TTTLS13::ECH.dup
      module DifferentAlpnECH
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
              # ClientHelloOuter offers only h2
              TTTLS13::Message::ClientHello.new(
                legacy_version: aad.legacy_version,
                legacy_session_id: aad.legacy_session_id,
                cipher_suites: aad.cipher_suites,
                legacy_compression_methods: aad.legacy_compression_methods,
                extensions: aad.extensions.merge(
                  TTTLS13::Message::ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION => \
                    TTTLS13::Message::Extension::Alpn.new(['h2'])
                )
              )
            end
            # rubocop: enable Metrics/ParameterLists
          end
        )
      end
    end
    # rubocop: enable Metrics/ClassLength
  end
end
