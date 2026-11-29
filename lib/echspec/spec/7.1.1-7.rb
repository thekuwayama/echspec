module EchSpec
  module Spec
    class Spec7_1_1_7 < WithSocket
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
        Spec7_1_1_7.new.do_validate_ee_retry_configs_after_hrr(hostname, port)
      end

      # @param hostname [String]
      # @param port [Integer]
      #
      # @return [EchSpec::Ok | Err]
      def do_validate_ee_retry_configs_after_hrr(hostname, port)
        with_socket(hostname, port) do |socket|
          recv = send_2nd_ch_with_greased_ech(socket, hostname)
          validate_ee_ech(recv)
        rescue ECHConfig::DecodeError
          Err.new('EncryptedExtensions "encrypted_client_hello" extension could not be decoded', message_stack)
        end
      end

      # @param ee [TTTLS13::Message::EncryptedExtensions]
      #
      # @return [EchSpec::Ok | Err]
      def validate_ee_ech(ee)
        # Extensions#[] returns nil for UnknownExtension, so use super_fetch.
        ex = ee.extensions.super_fetch(TTTLS13::Message::ExtensionType::ENCRYPTED_CLIENT_HELLO, nil)
        case ex
        in TTTLS13::Message::Extension::ECHEncryptedExtensions
          return Err.new('EncryptedExtensions "encrypted_client_hello" extension did not have "retry_configs"', message_stack) \
            if ex.retry_configs.nil? || ex.retry_configs.empty?

          Ok.new(nil)
        in nil
          Err.new('EncryptedExtensions did not include "encrypted_client_hello" extension', message_stack)
        in TTTLS13::Message::Extension::UnknownExtension
          # tttls1.3 deserializes the extension whose length field mismatches as UnknownExtension
          Err.new('EncryptedExtensions "encrypted_client_hello" extension could not be decoded', message_stack)
        end
      end

      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/CyclomaticComplexity
      # rubocop: disable Metrics/MethodLength
      def send_2nd_ch_with_greased_ech(socket, hostname)
        # send 1st ClientHello with greased ech
        conn = TLS13Client::Connection.new(socket, :client)
        exs, = TLS13Client.gen_ch_extensions(hostname)
        # for HRR
        exs[TTTLS13::Message::ExtensionType::KEY_SHARE] = TTTLS13::Message::Extension::KeyShare.new(
          msg_type: TTTLS13::Message::HandshakeType::CLIENT_HELLO,
          key_share_entry: [] # empty client_shares vector
        )
        ch1 = TTTLS13::Ech.new_greased_ch(
          TTTLS13::Message::ClientHello.new(
            cipher_suites: TTTLS13::CipherSuites.new(
              [
                TTTLS13::CipherSuite::TLS_AES_256_GCM_SHA384,
                TTTLS13::CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
                TTTLS13::CipherSuite::TLS_AES_128_GCM_SHA256
              ]
            ),
            extensions: exs
          ),
          TTTLS13::Ech.new_grease_ech
        )
        conn.send_record(
          TTTLS13::Message::Record.new(
            type: TTTLS13::Message::ContentType::HANDSHAKE,
            messages: [ch1],
            cipher: TTTLS13::Cryptograph::Passer.new
          )
        )
        @stack << ch1

        # receive HelloRetryRequest
        hrr, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        @stack << hrr
        raise Error::BeforeTargetSituationError, 'did not send expected handshake message: HelloRetryRequest' \
          unless hrr.is_a?(TTTLS13::Message::ServerHello) && hrr.hrr?

        # send 2nd ClientHello; the greased ech is copied from 1st ClientHello
        new_exs = TLS13Client.gen_newch_extensions(ch1, hrr)
        group = hrr.extensions[TTTLS13::Message::ExtensionType::KEY_SHARE].key_share_entry.first.group
        key_share, shared_secret = TTTLS13::Message::Extension::KeyShare.gen_ch_key_share([group])
        new_exs[TTTLS13::Message::ExtensionType::KEY_SHARE] = key_share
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
        @stack << ch

        # receive ServerHello
        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new)
        recv, = conn.recv_message(TTTLS13::Cryptograph::Passer.new) \
          if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
        @stack << recv
        raise Error::BeforeTargetSituationError, 'not received ServerHello' \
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
        hs_rcipher = TTTLS13::Endpoint.gen_cipher(
          sh.cipher_suite,
          key_schedule.server_handshake_write_key,
          key_schedule.server_handshake_write_iv
        )
        recv, = conn.recv_message(hs_rcipher)
        recv, = conn.recv_message(hs_rcipher) \
          if recv.is_a?(TTTLS13::Message::ChangeCipherSpec)
        @stack << recv
        raise Error::BeforeTargetSituationError, 'not received EncryptedExtensions' \
          unless recv.is_a?(TTTLS13::Message::EncryptedExtensions)

        recv
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/CyclomaticComplexity
      # rubocop: enable Metrics/MethodLength
    end
  end
end
