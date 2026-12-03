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
        ech_config = try_get_ech_config(fpath, hostname, force_compliant)

        do_run(port, hostname, ech_config, spec_groups, verbose)
      end

      # @param fpath [String | NilClass]
      # @param port [Integer]
      # @param hostname [String]
      # @param sections [Array<String>]
      # @param verbose [Boolean]
      def run_only(fpath, port, hostname, sections, verbose)
        targets = spec_groups.filter { |g| sections.include?(g.section) }
        force_compliant = sections.include?(Spec9.section)

        TTTLS13::Logging.logger.level = Logger::WARN
        puts 'TLS Encrypted Client Hello Server'
        ech_config = try_get_ech_config(fpath, hostname, force_compliant)

        do_run(port, hostname, ech_config, targets, verbose)
      end

      # @param port [Integer]
      # @param hostname [String]
      # @param ech_config [ECHConfig]
      # @param targets [Array<EchSpec::SpecGroup>]
      # @param verbose [Boolean]
      def do_run(port, hostname, ech_config, targets, verbose)
        rdus = targets.flat_map do |g|
          g.spec_cases.map do |sc|
            result = sc.method.call(hostname, port, ech_config)
            desc = desc(sc.description, g.section)
            url = url(g.section)
            ResultDescURL.new(result:, desc:, url:)
          end
        end

        print_results(rdus, verbose)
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
      def try_get_ech_config(fpath, hostname, force_compliant)
        # https://datatracker.ietf.org/doc/html/rfc9849#section-9
        result = Spec9.try_get_ech_config(fpath, hostname, force_compliant)
        desc = desc(Spec9.description, Spec9.section)
        url = url(Spec9.section)

        case result
        in Ok(ech_config) if force_compliant
          print_summary(result, desc)
          ech_config
        in Ok(ech_config)
          ech_config
        in Err(details, _)
          print_results([ResultDescURL.new(result:, desc:, url:)], true)
          exit 1
        end
      end

      def spec_groups
        # https://datatracker.ietf.org/doc/html/rfc9849#section-5
        groups = [Spec5_11, Spec5_1_9, Spec5_1_10]

        # https://datatracker.ietf.org/doc/html/rfc9849#section-7
        groups += [Spec7_3, Spec7_5, Spec7_1_11, Spec7_1_13, Spec7_1_14_2_1, Spec7_1_1_2, Spec7_1_1_5, Spec7_1_1_7, Spec7_2_1]

        groups.map(&:spec_group)
      end

      def sections
        (spec_groups + [Spec9]).map(&:section)
      end
    end
  end
end
