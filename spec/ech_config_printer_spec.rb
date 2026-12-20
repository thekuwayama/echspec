require_relative 'spec_helper'

using EchSpec::Refinements

RSpec.describe EchSpec::CLI::EchConfigPrinter do
  let(:printer) do
    Class.new { include EchSpec::CLI::EchConfigPrinter }.new
  end

  let(:ech_config) do
    EchSpec::Spec::Must9.parse_pem(File.open("#{__dir__}/../fixtures/echconfigs.pem").read).obj.to_a.first
  end

  let(:ech_config_with_unknown_extension) do
    ECHConfig.new(
      ech_config.version,
      ECHConfig::ECHConfigContents.new(
        ech_config.echconfig_contents.key_config,
        ech_config.echconfig_contents.maximum_name_length,
        ech_config.echconfig_contents.public_name,
        ECHConfig::ECHConfigContents::Extensions.new(
          [ECHConfig::ECHConfigContents::Extensions::UnknownExtension.new(0xfafa, "\x01\x02")]
        )
      )
    )
  end

  context 'field_pairs' do
    it 'returns fields of ECHConfig without extensions' do
      expect(printer.field_pairs(ech_config)).to eq [
        ['ECHConfig:', ''],
        ['  version(hex):', 'fe 0d'],
        ['  length(integer):', 58],
        ['  contents:', ''],
        ['    key_config:', ''],
        ['      config_id(integer):', 231],
        ['      kem_id(hex):', '00 20'],
        ['      public_key(hex):', '3c c1 53 76 06 db 1c 3a 5d ef 42 17 94 cc 77 88 91 59 8a 22 2c 9d 52 10 c2 96 20 38 8b 24 11 0b'],
        ['      cipher_suites:', ''],
        ['        kdf_id(hex):', '00 01'],
        ['        aead_id(hex):', '00 01'],
        ['    maximum_name_length(integer):', 0],
        ['    public_name(string):', 'example.com'],
        ['    extensions(hex):', '']
      ]
    end

    it 'returns extensions in hex, if ECHConfig has an extension' do
      expect(printer.field_pairs(ech_config_with_unknown_extension).last).to eq ['    extensions(hex):', 'fa fa 00 02 01 02']
    end
  end
end
