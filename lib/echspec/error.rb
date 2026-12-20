module EchSpec
  module Error
    # Generic error, common for all classes under EchSpec::Error module.
    class Error < StandardError; end

    # Raised if the server behaves unintended before the target situation.
    class BeforeTargetSituationError < Error; end

    # Raised if the server does not send the expected handshake message before the target situation.
    class MissingHandshakeMessageError < BeforeTargetSituationError
      # @param msg [String]
      def initialize(msg)
        super("did not send expected handshake message: #{msg}")
      end
    end
  end
end
