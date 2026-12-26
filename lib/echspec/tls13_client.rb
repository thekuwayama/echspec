module EchSpec
  # rubocop: disable Metrics/ModuleLength
  module TLS13Client
    DEFAULT_CH_CIPHER_SUITES = [
      TTTLS13::CipherSuite::TLS_AES_256_GCM_SHA384,
      TTTLS13::CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
      TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256
    ].freeze

    class Connection < TTTLS13::Connection
      # @param socket [Socket]
      # @param side [:client or :server]

      # @param cipher [TTTLS13::Cryptograph::$Object]
      #
      # @return [TTTLS13::Message::$Object]
      # @return [String]
      def recv_message(cipher)
        return @message_queue.shift unless @message_queue.empty?

        messages = nil
        orig_msgs = []
        loop do
          record, orig_msgs = recv_record(cipher)
          messages = record.messages
          break unless messages.empty?
        end

        @message_queue += messages[1..].zip(orig_msgs[1..])
        message = messages.first
        orig_msg = orig_msgs.first

        [message, orig_msg]
      end

      # @param cipher [TTTLS13::Cryptograph::$Object]
      # @param stack [EchSpec::Log::MessageStack]
      #
      # @return [TTTLS13::Message::$Object]
      def recv_message_skipping_ccs(cipher, stack)
        recv, = recv_message(cipher)
        stack << recv
        if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
          recv, = recv_message(cipher)
          stack << recv
        end
        recv
      end
    end

    # rubocop: disable Metrics/ClassLength
    class << self
      # @param hostname [String]
      #
      # @return [TTTLS13::Message::Extensions]
      # @return [Hash of NamedGroup => OpenSSL::PKey::EC.$Object]
      def gen_ch_extensions(hostname)
        exs = TTTLS13::Message::Extensions.new
        # server_name
        exs << TTTLS13::Message::Extension::ServerName.new(hostname)

        # supported_versions: only TLS 1.3
        exs << TTTLS13::Message::Extension::SupportedVersions.new(
          msg_type: TTTLS13::Message::HandshakeType::CLIENT_HELLO
        )

        # signature_algorithms
        exs << TTTLS13::Message::Extension::SignatureAlgorithms.new(
          [
            TTTLS13::SignatureScheme::ECDSA_SECP256R1_SHA256,
            TTTLS13::SignatureScheme::ECDSA_SECP384R1_SHA384,
            TTTLS13::SignatureScheme::ECDSA_SECP521R1_SHA512,
            TTTLS13::SignatureScheme::RSA_PSS_RSAE_SHA256,
            TTTLS13::SignatureScheme::RSA_PSS_RSAE_SHA384,
            TTTLS13::SignatureScheme::RSA_PSS_RSAE_SHA512,
            TTTLS13::SignatureScheme::RSA_PKCS1_SHA256,
            TTTLS13::SignatureScheme::RSA_PKCS1_SHA384,
            TTTLS13::SignatureScheme::RSA_PKCS1_SHA512
          ]
        )

        # supported_groups
        groups = [
          TTTLS13::NamedGroup::SECP256R1,
          TTTLS13::NamedGroup::SECP384R1,
          TTTLS13::NamedGroup::SECP521R1
        ]
        exs << TTTLS13::Message::Extension::SupportedGroups.new(groups)

        # key_share
        key_share, shared_secret = TTTLS13::Message::Extension::KeyShare.gen_ch_key_share(
          groups
        )
        exs << key_share

        [exs, shared_secret]
      end

      # @param ch1 [TTTLS13::Message::ClientHello]
      # @param hrr [TTTLS13::Message::ServerHello]
      #
      # @return [TTTLS13::Message::Extensions]
      # @return [Hash of NamedGroup => OpenSSL::PKey::EC.$Object or NilClass]
      def gen_newch_extensions(ch1, hrr)
        exs = TTTLS13::Message::Extensions.new
        # key_share
        if hrr.extensions.include?(TTTLS13::Message::ExtensionType::KEY_SHARE)
          group = hrr.extensions[TTTLS13::Message::ExtensionType::KEY_SHARE]
                     .key_share_entry.first.group
          key_share, shared_secret = TTTLS13::Message::Extension::KeyShare.gen_ch_key_share([group])
          exs << key_share
        end

        # cookie
        exs << hrr.extensions[TTTLS13::Message::ExtensionType::COOKIE] \
          if hrr.extensions.include?(TTTLS13::Message::ExtensionType::COOKIE)

        [ch1.extensions.merge(exs), shared_secret]
      end

      # @param socket [TCPSocket]
      # @param hostname [String]
      # @param stack [EchSpec::Log::MessageStack]
      #
      # @raise [EchSpec::Error::BeforeTargetSituationError]
      #
      # @return [TTTLS13::Transcript]
      # @return [TTTLS13::KeySchedule]
      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_ch_with_greased_ech(socket, hostname, stack)
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, shared_secret = TLS13Client.gen_ch_extensions(hostname)
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )
        stack << inner

        ch = TTTLS13::ECH.new_greased_ch(inner, TTTLS13::ECH.new_grease_ech)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        stack << ch

        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        stack << recv
        raise Error::MissingHandshakeMessageError, 'ServerHello' \
          unless recv.is_a?(TTTLS13::Message::ServerHello) && !recv.hrr?

        transcript = TTTLS13::Transcript.new
        transcript[TTTLS13::CH] = [ch, ch.serialize]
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
        [TLS13Client.recv_server_handshake_messages(conn, transcript, key_schedule, stack), key_schedule]
      end

      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength

      # @param socket [TCPSocket]
      # @param hostname [String]
      # @param stack [EchSpec::Log::MessageStack]
      #
      # @raise [EchSpec::Error::BeforeTargetSituationError]
      #
      # @return [TTTLS13::Transcript]
      # @return [TTTLS13::KeySchedule]
      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def send_2nd_ch_with_greased_ech(socket, hostname, stack)
        # send 1st ClientHello with greased ech
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # for HRR
        key_share = TTTLS13::Message::Extension::KeyShare.new(
          msg_type: TTTLS13::Message::HandshakeType::CLIENT_HELLO,
          key_share_entry: [] # empty client_shares vector
        )
        exs[TTTLS13::Message::ExtensionType::KEY_SHARE] = key_share
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )
        stack << inner

        ch1 = TTTLS13::ECH.new_greased_ch(inner, TTTLS13::ECH.new_grease_ech)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch1],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        stack << ch1

        # receive HelloRetryRequest
        hrr, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        stack << hrr
        raise Error::MissingHandshakeMessageError, 'HelloRetryRequest' \
          unless hrr.is_a?(TTTLS13::Message::ServerHello) && hrr.hrr?
        raise Error::BeforeTargetSituationError, 'HelloRetryRequest did not include "key_share" extension' \
          unless hrr.extensions.include?(TTTLS13::Message::ExtensionType::KEY_SHARE)

        # send 2nd ClientHello; the greased ech is copied from 1st ClientHello
        new_exs, shared_secret = TLS13Client.gen_newch_extensions(ch1, hrr)
        ch = TTTLS13::Message::ClientHello.new(
          legacy_version: ch1.legacy_version,
          random: ch1.random,
          legacy_session_id: ch1.legacy_session_id,
          cipher_suites: ch1.cipher_suites,
          legacy_compression_methods: ch1.legacy_compression_methods,
          extensions: new_exs
        )
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        stack << ch

        # receive ServerHello
        recv = conn.recv_message_skipping_ccs(TTTLS13::Cryptograph::Passer.new, stack)
        raise Error::MissingHandshakeMessageError, 'ServerHello' \
          unless recv.is_a?(TTTLS13::Message::ServerHello) && !recv.hrr?

        # receive EncryptedExtensions
        sh = recv
        transcript = TTTLS13::Transcript.new
        transcript[TTTLS13::CH1] = [ch1, ch1.serialize]
        transcript[TTTLS13::HRR] = [hrr, hrr.serialize]
        transcript[TTTLS13::CH] = [ch, ch.serialize]
        transcript[TTTLS13::SH] = [sh, sh.serialize]
        kse = sh.extensions[TTTLS13::Message::ExtensionType::KEY_SHARE].key_share_entry.first
        key_schedule = TTTLS13::KeySchedule.new(
          psk: nil,
          shared_secret: shared_secret.build(kse.group, kse.key_exchange),
          cipher_suite: sh.cipher_suite,
          transcript:
        )
        [TLS13Client.recv_server_handshake_messages(conn, transcript, key_schedule, stack), key_schedule]
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/MethodLength

      # @param conf [ECHConfig::ECHConfigContents::HpkeKeyConfig]
      #
      # @return [Boolean]
      def select_ech_hpke_cipher_suite(conf)
        TTTLS13::STANDARD_CLIENT_ECH_HPKE_SYMMETRIC_CIPHER_SUITES.find do |cs|
          conf.cipher_suites.include?(cs)
        end
      end

      # @param socket [TCPSocket]
      # @param hostname [String]
      # @param ech_config [ECHConfig]
      # @param stack [EchSpec::Log::MessageStack]
      #
      # @raise [EchSpec::Error::BeforeTargetSituationError]
      #
      # @return [EchSpec::TLS13Client::Connection]
      # @return [TTTLS13::Message::ClientHello] ClientHelloInner
      # @return [TTTLS13::Message::ClientHello]
      # @return [TTTLS13::Message::ServerHello] HelloRetryRequest
      # @return [TTTLS13::ECH::State]
      def recv_hrr(socket, hostname, ech_config, stack)
        # send 1st ClientHello
        conn = TLS13Client::Connection.new(socket, :client)
        inner_ech = TTTLS13::Message::Extension::ECHClientHello.new_inner
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # for HRR
        key_share = TTTLS13::Message::Extension::KeyShare.new(
          msg_type: TTTLS13::Message::HandshakeType::CLIENT_HELLO,
          key_share_entry: [] # empty client_shares vector
        )
        exs[TTTLS13::Message::ExtensionType::KEY_SHARE] = key_share
        inner = TTTLS13::Message::ClientHello.new(
          cipher_suites: TTTLS13::CipherSuites.new(TLS13Client::DEFAULT_CH_CIPHER_SUITES),
          extensions: exs.merge(
            TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
          )
        )
        stack << inner

        selector = proc { |x| TLS13Client.select_ech_hpke_cipher_suite(x) }
        ch, _inner, ech_state = TTTLS13::ECH.offer_ech(inner, ech_config, selector)
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        stack << ch

        # receive HelloRetryRequest
        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        stack << recv
        raise Error::MissingHandshakeMessageError, 'HelloRetryRequest' \
          unless recv.is_a?(TTTLS13::Message::ServerHello) && recv.hrr?

        [conn, inner, ch, recv, ech_state]
      end

      # @param conn [EchSpec::TLS13Client::Connection]
      # @param transcript [TTTLS13::Transcript] including ClientHello and ServerHello
      # @param key_schedule [TTTLS13::KeySchedule]
      # @param stack [EchSpec::Log::MessageStack]
      #
      # @raise [EchSpec::Error::BeforeTargetSituationError]
      #
      # @return [TTTLS13::Transcript]
      def recv_server_handshake_messages(conn, transcript, key_schedule, stack)
        sh, = transcript[TTTLS13::SH]
        hs_rcipher = TTTLS13::Endpoint.gen_cipher(
          sh.cipher_suite,
          key_schedule.server_handshake_write_key,
          key_schedule.server_handshake_write_iv
        )
        recv = conn.recv_message_skipping_ccs(hs_rcipher, stack)
        raise Error::MissingHandshakeMessageError, 'EncryptedExtensions' \
          unless recv.is_a?(TTTLS13::Message::EncryptedExtensions)

        transcript[TTTLS13::EE] = [recv, recv.serialize]
        recv, = conn.recv_message(hs_rcipher)
        stack << recv
        raise Error::MissingHandshakeMessageError, 'Certificate' \
          unless recv.is_a?(TTTLS13::Message::Certificate)

        transcript[TTTLS13::CT] = [recv, recv.serialize]
        recv, = conn.recv_message(hs_rcipher)
        stack << recv
        raise Error::MissingHandshakeMessageError, 'CertificateVerify' \
          unless recv.is_a?(TTTLS13::Message::CertificateVerify)

        transcript[TTTLS13::CV] = [recv, recv.serialize]
        recv, = conn.recv_message(hs_rcipher)
        stack << recv
        raise Error::MissingHandshakeMessageError, 'Finished' \
          unless recv.is_a?(TTTLS13::Message::Finished)

        transcript[TTTLS13::SF] = [recv, recv.serialize]
        transcript
      end
    end
    # rubocop: enable Metrics/ClassLength
  end
  # rubocop: enable Metrics/ModuleLength
end
