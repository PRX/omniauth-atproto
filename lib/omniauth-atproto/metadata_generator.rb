require 'uri'

module OmniAuth
  module Atproto
    class MetadataGenerator
      def self.generate(options)
        client_id = options[:client_id].to_s
        redirect_uri = options[:redirect_uri].to_s
        client_jwk = options[:client_jwk]
        scope = (options[:scope] || 'atproto').to_s

        validate_client_id!(client_id)
        validate_redirect_uri!(redirect_uri)
        validate_client_jwk!(client_jwk)
        validate_scope!(scope)
        validate_client_uri!(options[:client_uri], client_id)

        {
          client_id: client_id,
          application_type: 'web',
          client_name: options[:client_name],
          client_uri: options[:client_uri],
          dpop_bound_access_tokens: true,
          grant_types: %w[authorization_code refresh_token],
          redirect_uris: [redirect_uri],
          response_types: ['code'],
          scope: scope,
          token_endpoint_auth_method: 'private_key_jwt',
          token_endpoint_auth_signing_alg: 'ES256',
          jwks: {
            keys: [client_jwk]
          }
        }.compact
      end

      # https, no port, and no query or fragment
      def self.validate_client_id!(client_id)
        raise ArgumentError.new('client_id must be an https URL without a port') unless valid_client_id?(client_id)
      rescue URI::InvalidURIError
        raise ArgumentError.new('client_id must be an https URL without a port')
      end

      def self.valid_client_id?(client_id)
        uri = URI.parse(client_id)
        uri.is_a?(URI::HTTPS) && uri.host && !uri.userinfo && !uri.query && !uri.fragment &&
          uri.to_s == "https://#{uri.host}#{uri.path}"
      end

      # The strategy's callback URL has no query or fragment
      def self.validate_redirect_uri!(redirect_uri)
        raise ArgumentError.new('redirect_uri must be an https URL') unless valid_redirect_uri?(redirect_uri)
      rescue URI::InvalidURIError
        raise ArgumentError.new('redirect_uri must be an https URL')
      end

      def self.valid_redirect_uri?(redirect_uri)
        uri = URI.parse(redirect_uri)
        uri.is_a?(URI::HTTPS) && uri.host && !uri.userinfo && !uri.query && !uri.fragment
      end

      # Publishing a private JWK would leak the client key
      def self.validate_client_jwk!(client_jwk)
        valid = client_jwk.is_a?(Hash) && (client_jwk[:kty] || client_jwk['kty']) && !(client_jwk[:d] || client_jwk['d'])
        raise ArgumentError.new('client_jwk must be a public JWK') unless valid
      end

      def self.validate_scope!(scope)
        return if scope.split.include?('atproto')

        raise ArgumentError.new('scope must include atproto')
      end

      # If given, client_uri shares the client_id's hostname
      def self.validate_client_uri!(client_uri, client_id)
        return if client_uri.nil?

        uri = URI.parse(client_uri.to_s)
        client_id_uri = URI.parse(client_id)
        valid = uri.is_a?(URI::HTTPS) && uri.host && !uri.userinfo && uri.host.downcase == client_id_uri.host.to_s.downcase
        raise ArgumentError.new('client_uri must be an https URL on the client_id hostname') unless valid
      rescue URI::InvalidURIError
        raise ArgumentError.new('client_uri must be an https URL on the client_id hostname')
      end
    end
  end
end
