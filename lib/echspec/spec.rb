module EchSpec
  module Spec
    class << self
      using Refinements

      # @param msg [TTTLS13::Message::Record]
      # @param desc [Symbol]
      #
      # @return [Boolean]
      def expect_alert(msg, desc)
        msg.is_a?(TTTLS13::Message::Alert) &&
          msg.description == TTTLS13::Message::ALERT_DESCRIPTION[desc]
      end

      ResultDescURL = Struct.new(:result, :desc, :url)

      # @param rdus [Array<ResultDescURL>] result: EchSpec::Ok | Err, desc: String, url: URI
      # @param verbose [Boolean]
      def print_results(rdus, verbose)
        rdus.each { |rdu| print_summary(rdu.result, rdu.desc) }
        failures = rdus.filter { |rdu| rdu.result.is_a? Err }
        return if failures.empty?

        puts
        puts 'Failures:'
        puts
        failures.each
                .with_index { |rdu, idx| print_err_details(rdu.result, rdu.url, idx, rdu.desc, verbose) }
        puts "#{failures.length} failure".red
      end

      # @param result [EchSpec::Ok | Err]
      # @param desc [String]
      def print_summary(result, desc)
        check = "\u2714"
        cross = "\u0078"
        summary = case result
                  in Ok
                    "#{check} #{desc}".green.indent
                  in Err
                    "#{cross} #{desc}".red.indent
                  end
        puts summary
      end

      # @param err [EchSpec::Err]
      # @param url [String]
      # @param idx [Integer]
      # @param desc [String]
      # @param verbose [Boolean]
      def print_err_details(err, url, idx, desc, verbose)
        puts "#{idx + 1}) #{desc}".indent
        puts url.indent.indent
        puts err.details.indent.indent
        warn err.message_stack if verbose && !err.message_stack.nil?
        puts
      end
    end

    class WithSocket
      def with_socket(hostname, port)
        socket = TCPSocket.new(hostname, port)
        yield(socket)
      rescue Timeout::Error
        Err.new("#{hostname}:#{port} connection timeout", message_stack)
      rescue Errno::ECONNREFUSED
        Err.new("#{hostname}:#{port} connection refused", message_stack)
      rescue Error::BeforeTargetSituationError => e
        Err.new(e.message, message_stack)
      ensure
        socket&.close
      end

      def initialize
        @stack = Log::MessageStack.new
      end

      def message_stack
        @stack.marshal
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

      # @param transcript [TTTLS13::Transcript] including CH and SH
      # @param key_schedule [TTTLS13::KeySchedule]
      #
      # @return [EchSpec::Ok | Err]
      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/CyclomaticComplexity
      # rubocop: disable Metrics/MethodLength
      def validate_server_handshake_messages(transcript, key_schedule)
        return Err.new('did not send expected handshake message: EncryptedExtensions', message_stack) \
          unless transcript.include?(TTTLS13::EE)

        return Err.new('did not send expected handshake message: Certificate', message_stack) \
          unless transcript.include?(TTTLS13::CT)

        ct, = transcript[TTTLS13::CT]
        return Err.new('Certificate was not trusted', message_stack) \
          unless TTTLS13::Endpoint.trusted_certificate?(ct.certificate_list)

        return Err.new('did not send expected handshake message: CertificateVerify', message_stack) \
          unless transcript.include?(TTTLS13::CV)

        sh, = transcript[TTTLS13::SH]
        cv, = transcript[TTTLS13::CV]
        digest = TTTLS13::CipherSuite.digest(sh.cipher_suite)
        return Err.new('CertificateVerify.signature could not be verified', message_stack) \
          unless TTTLS13::Endpoint.verified_certificate_verify?(
            public_key: ct.certificate_list.first.cert_data.public_key,
            signature_scheme: cv.signature_scheme,
            signature: cv.signature,
            context: 'TLS 1.3, server CertificateVerify',
            hash: transcript.hash(digest, TTTLS13::CT)
          )

        return Err.new('did not send expected handshake message: Finished', message_stack) \
          unless transcript.include?(TTTLS13::SF)

        sf, = transcript[TTTLS13::SF]
        return Err.new('Finished.verify_data did not match', message_stack) \
          unless TTTLS13::Endpoint.verified_finished?(
            finished: sf,
            digest:,
            finished_key: key_schedule.server_finished_key,
            hash: transcript.hash(digest, TTTLS13::CV)
          )

        Ok.new(nil)
      end
      # rubocop: enable Metrics/AbcSize
      # rubocop: enable Metrics/CyclomaticComplexity
      # rubocop: enable Metrics/MethodLength
    end
  end
end

Dir["#{File.dirname(__FILE__)}/spec/*.rb"].sort.each { |f| require f }

module EchSpec
  module Spec
    class << self
      using Refinements

      # @param fpath [String | NilClass]
      # @param port [Integer]
      # @param hostname [String]
      # @param force_compliant [Boolean]
      # @param verbose [Boolean]
      def run(fpath, port, hostname, force_compliant, verbose)
        TTTLS13::Logging.logger.level = Logger::WARN
        puts 'TLS Encrypted Client Hello Server'
        # from the PEM file, or the HTTPS resource record of hostname
        ech_configs = try_get_ech_configs(fpath, hostname)
        ech_config, must9_rdu = try_select_ech_config_to_offer(ech_configs, force_compliant)

        generic_rdus = generics.flat_map do |g|
          next [do_run_ech_config_list(port, hostname, ech_configs)] if g == Generic4_11

          do_run(port, hostname, ech_config, [g])
        end

        rdus = generic_rdus +
               [must9_rdu].compact +
               do_run(port, hostname, ech_config, musts)
        print_results(rdus, verbose)
      end

      # @param fpath [String | NilClass]
      # @param port [Integer]
      # @param hostname [String]
      # @param sections [Array<String>]
      # @param verbose [Boolean]
      def run_only(fpath, port, hostname, sections, verbose)
        generic_targets = generics.filter { |g| sections.include?(g.section) }
        must_targets = musts.filter { |g| sections.include?(g.section) }
        force_compliant = sections.include?(Must9.section)

        TTTLS13::Logging.logger.level = Logger::WARN
        puts 'TLS Encrypted Client Hello Server'
        # from the PEM file, or the HTTPS resource record of hostname
        ech_configs = try_get_ech_configs(fpath, hostname)
        ech_config, must9_rdu = try_select_ech_config_to_offer(ech_configs, force_compliant)

        generic_rdus = generic_targets.flat_map do |g|
          next [do_run_ech_config_list(port, hostname, ech_configs)] if g == Generic4_11

          do_run(port, hostname, ech_config, [g])
        end

        rdus = generic_rdus +
               [must9_rdu].compact +
               do_run(port, hostname, ech_config, must_targets)
        print_results(rdus, verbose)
      end

      # @param port [Integer]
      # @param hostname [String]
      # @param ech_config [ECHConfig]
      # @param targets [Array<EchSpec::SpecGroup>]
      #
      # @return [Array<ResultDescURL>]
      def do_run(port, hostname, ech_config, targets)
        targets.flat_map do |g|
          g.spec_cases.map do |sc|
            result = sc.method.call(hostname, port, ech_config)
            desc = desc(sc.description, g.section)
            url = url(g.section)
            ResultDescURL.new(result:, desc:, url:)
          end
        end
      end

      # @param port [Integer]
      # @param hostname [String]
      # @param ech_configs [ECHConfigList]
      #
      # @return [ResultDescURL]
      def do_run_ech_config_list(port, hostname, ech_configs)
        result = Generic4_11.validate_each_ech_config_and_cipher_suite(hostname, port, ech_configs)
        desc = desc(Generic4_11.description, Generic4_11.section)
        url = url(Generic4_11.section)
        ResultDescURL.new(result:, desc:, url:)
      end

      # @param description [String]
      # @param section [String]
      #
      # @return [String]
      def desc(description, section)
        "#{description} [#{section}]"
      end

      # @param section [String]
      #
      # @return [String]
      def url(section)
        "https://datatracker.ietf.org/doc/html/rfc9849#section-#{section}"
      end

      # @param ech_configs [ECHConfigList]
      # @param force_compliant [Boolean]
      #
      # @return [ECHConfig]
      # @return [ResultDescURL | NilClass] nil if not force_compliant
      def try_select_ech_config_to_offer(ech_configs, force_compliant)
        # https://datatracker.ietf.org/doc/html/rfc9849#section-9
        must9_rdu = validate_compliant_ech_configs(ech_configs) if force_compliant
        # https://datatracker.ietf.org/doc/html/rfc9849#section-4-11
        ech_config = force_compliant ? ech_configs.compliant_ech_config : ech_configs.preferred_ech_config

        [ech_config, must9_rdu]
      end

      # @param fpath [String | NilClass]
      # @param hostname [String]
      #
      # @return [ECHConfigList]
      def try_get_ech_configs(fpath, hostname)
        result = Must9.try_get_ech_configs(fpath, hostname)
        desc = desc(Must9.description, Must9.section)
        url = url(Must9.section)

        case result
        in Ok(ech_configs)
          ech_configs
        in Err
          print_results([ResultDescURL.new(result:, desc:, url:)], true)
          exit 1
        end
      end

      # @param ech_configs [ECHConfigList]
      #
      # @return [ResultDescURL]
      def validate_compliant_ech_configs(ech_configs)
        # https://datatracker.ietf.org/doc/html/rfc9849#section-9
        result = Must9.validate_compliant_ech_configs(ech_configs)
        desc = desc(Must9.description, Must9.section)
        url = url(Must9.section)

        case result
        in Ok
          ResultDescURL.new(result:, desc:, url:)
        in Err
          print_results([ResultDescURL.new(result:, desc:, url:)], true)
          exit 1
        end
      end

      def spec_groups
        generics + musts
      end

      def generics
        groups = [Generic3_2_4_2_1].map(&:spec_group)
        groups += [Generic4_11]
        groups + [Generic5_1_6, Generic5_1_9, Generic5_1_10, Generic6_1_7_1, Generic6_1_7_4].map(&:spec_group)
      end

      def musts
        # https://datatracker.ietf.org/doc/html/rfc9849#section-5
        groups = [Must5_11, Must5_1_9, Must5_1_10]

        # https://datatracker.ietf.org/doc/html/rfc9849#section-7
        groups += [Must7_3, Must7_5, Must7_1_11, Must7_1_13, Must7_1_14_2_1, Must7_1_1_2, Must7_1_1_5, Must7_1_1_7, Must7_2_1]

        groups.map(&:spec_group)
      end

      def sections
        (spec_groups + [Must9]).map(&:section)
      end
    end
  end
end
