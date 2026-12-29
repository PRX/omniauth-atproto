require 'json'
require 'net/http'
require 'uri'
require 'omniauth-atproto/safe_http'

module OmniAuth
  module Atproto
    # Finds the authorization server for a PDS and validates its metadata
    module Discovery
    private

      # The handle's DID, and the PDS it's hosted on
      def resolve_pds(handle)
        resolver = OmniAuth::Atproto::Resolver.new
        did = resolver.resolve_handle(handle)
        raise OmniAuth::Error.new('Handle parameter did not resolve to a did') unless did

        pds_endpoint = resolver.resolve_did(did).pds_endpoint.to_s.chomp('/')
        raise OmniAuth::Error.new('DID document has no PDS endpoint') if pds_endpoint.empty?

        [did.to_s, pds_endpoint]
      end

      def get_authorization_server(pds_endpoint)
        response = OmniAuth::Atproto::SafeHttp.request(:get, "#{pds_endpoint}/.well-known/oauth-protected-resource")
        raise OmniAuth::Error.new("Failed to get PDS authorization server: #{response.code}") unless response.is_a?(Net::HTTPSuccess)

        servers = JSON.parse(response.body)['authorization_servers']
        raise OmniAuth::Error.new('No authorization server found in response') unless servers.is_a?(Array) && servers.length == 1

        servers.first
      end

      def get_authorization_data(issuer)
        validate_issuer_url!(issuer)
        response = OmniAuth::Atproto::SafeHttp.request(:get, "#{issuer}/.well-known/oauth-authorization-server")
        raise OmniAuth::Error.new("Failed to get authorization server metadata: #{response.code}") unless response.is_a?(Net::HTTPSuccess)

        result = JSON.parse(response.body)
        raise OmniAuth::Error.new('Invalid metadata - issuer mismatch') unless result['issuer'] == issuer

        %w[authorization_endpoint token_endpoint pushed_authorization_request_endpoint].each do |field|
          validate_endpoint!(result[field], field)
        end

        # we cannot keep everything in session (cookie overflow error)
        fields = %w[issuer authorization_endpoint token_endpoint pushed_authorization_request_endpoint]
        result.slice(*fields)
      end

      # The issuer is an https origin: no credentials, path, query or fragment
      def validate_issuer_url!(issuer)
        raise OmniAuth::Error.new('Invalid metadata - issuer is not an https origin') unless https_origin?(URI.parse(issuer.to_s))
      rescue URI::InvalidURIError
        raise OmniAuth::Error.new('Invalid metadata - issuer is not an https origin')
      end

      # Endpoints are absolute https URLs, so the browser and tokens go where they claim
      def validate_endpoint!(url, field)
        raise OmniAuth::Error.new("Invalid metadata - #{field} is not an https URL") unless https_url?(URI.parse(url.to_s))
      rescue URI::InvalidURIError
        raise OmniAuth::Error.new("Invalid metadata - #{field} is not an https URL")
      end

      def https_origin?(uri)
        https_url?(uri) && uri.path.empty? && !uri.query && !uri.fragment
      end

      def https_url?(uri)
        uri.is_a?(URI::HTTPS) && uri.host && !uri.userinfo && !uri.fragment
      end
    end
  end
end
