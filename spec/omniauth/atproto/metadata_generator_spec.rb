require 'spec_helper'

RSpec.describe OmniAuth::Atproto::MetadataGenerator do
  let(:client_id) { AtprotoStubs::CLIENT_ID }
  let(:redirect_uri) { 'https://app.example.com/auth/atproto/callback' }
  let(:client_jwk) { client_key_pair.last }

  def generate(**overrides)
    described_class.generate({client_id: client_id, redirect_uri: redirect_uri, client_jwk: client_jwk}.merge(overrides))
  end

  it "defaults to the strategy's atproto scope" do
    metadata = generate

    expect(metadata[:scope]).to eq('atproto')
    expect(metadata[:jwks]).to eq(keys: [client_jwk])
    expect(metadata[:redirect_uris]).to eq([redirect_uri])
  end

  it 'omits optional fields that were not given' do
    expect(generate.keys).not_to include(:client_name, :client_uri)
  end

  it 'requires an https client_id' do
    expect { generate(client_id: 'http://app.example.com/oauth/client-metadata.json') }.to raise_error(ArgumentError)
  end

  it 'rejects a client_id with a port' do
    expect { generate(client_id: 'https://app.example.com:8443/oauth/client-metadata.json') }.to raise_error(ArgumentError)
  end

  it 'requires an https redirect_uri' do
    expect { generate(redirect_uri: 'http://app.example.com/auth/atproto/callback') }.to raise_error(ArgumentError)
  end

  it 'requires the atproto scope' do
    expect { generate(scope: 'transition:generic') }.to raise_error(ArgumentError)
  end

  it 'requires a client_jwk' do
    expect { generate(client_jwk: nil) }.to raise_error(ArgumentError)
  end

  it 'rejects a private JWK' do
    expect { generate(client_jwk: client_jwk.merge(d: 'private')) }.to raise_error(ArgumentError)
  end

  it 'requires client_uri to share the client_id hostname' do
    expect { generate(client_uri: 'https://other.example.com') }.to raise_error(ArgumentError)
  end

  it 'accepts a client_uri on the client_id hostname' do
    expect(generate(client_uri: 'https://app.example.com')[:client_uri]).to eq('https://app.example.com')
  end
end
