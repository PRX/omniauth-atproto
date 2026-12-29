require 'jwt'
require 'securerandom'

module OmniAuth
  module Atproto
    # Authenticates the client with a JWT signed by its key (private_key_jwt)
    module ClientAuth
    private

      def client_assertion_params
        now = Time.now.to_i
        payload = {
          iss: options.client_id,
          sub: options.client_id,
          aud: options.client_options.site,
          jti: SecureRandom.uuid,
          iat: now,
          exp: now + 300
        }
        {
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: JWT.encode(payload, options.private_key, 'ES256', {typ: 'jwt', kid: options.client_jwk[:kid]})
        }
      end
    end
  end
end
