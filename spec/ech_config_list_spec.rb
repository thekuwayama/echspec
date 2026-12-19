require_relative 'spec_helper'

using EchSpec::Refinements

RSpec.describe ECHConfigList do
  let(:public_key) do
    OpenSSL::PKey.generate_key('X25519').raw_public_key
  end

  let(:compliant) do
    EchSpec::EchConfig.gen_ech_config(public_key)
  end

  let(:non_compliant_kem) do
    EchSpec::EchConfig.gen_ech_config(public_key, kem_id: EchSpec::HPKE::DHKEM_P256_HKDF_SHA256)
  end

  let(:non_compliant_kdf) do
    EchSpec::EchConfig.gen_ech_config(public_key, kdf_id: EchSpec::HPKE::HKDF_SHA384)
  end

  let(:non_compliant_aead) do
    EchSpec::EchConfig.gen_ech_config(public_key, aead_id: EchSpec::HPKE::CHACHA20_POLY1305)
  end

  context 'to_a' do
    it 'returns ECHConfigs' do
      expect(ECHConfigList.new([non_compliant_kem, compliant]).to_a).to eq [non_compliant_kem, compliant]
    end
  end

  context 'compliant_ech_config' do
    it 'returns the compliant ECHConfig' do
      expect(ECHConfigList.new([non_compliant_kem, compliant]).compliant_ech_config).to be compliant
    end

    it 'returns nil, if KEM is not DHKEM(X25519, HKDF-SHA256)' do
      expect(ECHConfigList.new([non_compliant_kem]).compliant_ech_config).to be_nil
    end

    it 'returns nil, if KDF is not HKDF-SHA256' do
      expect(ECHConfigList.new([non_compliant_kdf]).compliant_ech_config).to be_nil
    end

    it 'returns nil, if AEAD is not AES-128-GCM' do
      expect(ECHConfigList.new([non_compliant_aead]).compliant_ech_config).to be_nil
    end
  end

  context 'preferred_ech_config' do
    it 'returns the first ECHConfig' do
      expect(ECHConfigList.new([non_compliant_kem, compliant]).preferred_ech_config).to be non_compliant_kem
    end
  end
end
