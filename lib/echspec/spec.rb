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
        ech_config, must9_rdu = try_get_ech_config(fpath, hostname, force_compliant)

        rdus = do_run(port, hostname, ech_config, generic_groups) +
               [must9_rdu].compact +
               do_run(port, hostname, ech_config, must_groups)
        print_results(rdus, verbose)
      end

      # @param fpath [String | NilClass]
      # @param port [Integer]
      # @param hostname [String]
      # @param sections [Array<String>]
      # @param verbose [Boolean]
      def run_only(fpath, port, hostname, sections, verbose)
        generic_targets = generic_groups.filter { |g| sections.include?(g.section) }
        must_targets = must_groups.filter { |g| sections.include?(g.section) }
        force_compliant = sections.include?(Must9.section)

        TTTLS13::Logging.logger.level = Logger::WARN
        puts 'TLS Encrypted Client Hello Server'
        ech_config, must9_rdu = try_get_ech_config(fpath, hostname, force_compliant)

        rdus = do_run(port, hostname, ech_config, generic_targets) +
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

      # @param fpath [String | NilClass]
      # @param hostname [String]
      # @param force_compliant [Boolean]
      #
      # @return [ECHConfig]
      # @return [ResultDescURL | NilClass]
      def try_get_ech_config(fpath, hostname, force_compliant)
        # https://datatracker.ietf.org/doc/html/rfc9849#section-9
        result = Must9.try_get_ech_config(fpath, hostname, force_compliant)
        desc = desc(Must9.description, Must9.section)
        url = url(Must9.section)

        case result
        in Ok(ech_config) if force_compliant
          [ech_config, ResultDescURL.new(result:, desc:, url:)]
        in Ok(ech_config)
          [ech_config, nil]
        in Err(details, _)
          print_results([ResultDescURL.new(result:, desc:, url:)], true)
          exit 1
        end
      end

      def spec_groups
        generic_groups + must_groups
      end

      def generic_groups
        []
      end

      def must_groups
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
