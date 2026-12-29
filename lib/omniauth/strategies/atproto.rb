require 'omniauth-oauth2'
require 'openssl'
require 'uri'
require 'omniauth-atproto/safe_http'
require 'omniauth-atproto/discovery'
require 'omniauth-atproto/session'
require 'omniauth-atproto/client_auth'

module OmniAuth
  module Strategies
    class Atproto < OmniAuth::Strategies::OAuth2
      include OmniAuth::Atproto::ClientAuth
      include OmniAuth::Atproto::Discovery
      include OmniAuth::Atproto::Session

      # A failed login, with the key to fail the strategy with
      class LoginError < OmniAuth::Error
        attr_reader :key

        def initialize(key, message)
          super(message)
          @key = key
        end
      end

      option :fields, %i[handle]
      option :scope, 'atproto'
      option :pkce, true

      uid { access_token.params['sub'] }

      # The tokens are bound to this login's DPoP key, so apps that keep them need it too
      credentials { {'dpop_key' => @dpop_key.to_pem} }

      # The PDS hosts the account's data and API, so apps that keep the tokens call it.
      # It comes from the DID document resolved during sign in, not a later one.
      # The issuer is the authorization server, which isn't always the PDS.
      info do
        {
          did: access_token.params['sub'],
          nickname: verified_handle,
          pds_host: @pds_endpoint || did_document&.pds_endpoint,
          issuer: options.client_options.site,
          scope: access_token.params['scope']
        }
      end

      # The handle can be posted in the form or the query string
      def request_phase
        handle = request.params['handle'].to_s.strip.delete_prefix('@')
        authorization_info = discover_authorization_server(handle)
        @dpop_key = OpenSSL::PKey::EC.generate('prime256v1')
        use_authorization_server(authorization_info)
        # Lets the authorization server preselect the account
        options.authorize_params[:login_hint] = handle
        # Generates the state and PKCE verifier, and stores them in the session
        params = authorize_params
        redirect_url = pushed_authorization_url(authorization_info, params)
        store_authorization_info(params[:state], authorization_info)
        redirect redirect_url
      rescue LoginError => e
        fail!(e.key, e)
      end

      def callback_phase
        state = request.params['state'].to_s
        authorization_info = authorization_info_for(state)
        return fail!(:missing_authorization_info, OmniAuth::Error.new('No authorization request in progress')) unless authorization_info

        # The provider reports user-facing errors itself, and may leave out iss
        if request.params['error']
          forget_authorization_info(state)
          return super
        end

        # The response has to come from the server the request went to (RFC 9207)
        issuer = authorization_info['issuer']
        raise LoginError.new(:issuer_mismatch, "Callback is from #{request.params['iss'].inspect}, not #{issuer}") unless request.params['iss'] == issuer

        @expected_did = authorization_info['did']
        @pds_endpoint = authorization_info['pds']
        @dpop_nonce = authorization_info['dpop_nonce']
        @dpop_key = dpop_key_from(authorization_info)
        forget_authorization_info(state)
        use_authorization_server(authorization_info)
        super
      rescue LoginError => e
        fail!(e.key, e)
      end

      # The redirect_uri has to match the client metadata exactly, so leave off the query string
      def callback_url
        full_host + callback_path
      end

    private

      def build_access_token
        # The client key signs the client assertion, and this login's key the DPoP proof
        params = {
          grant_type: 'authorization_code',
          code: request.params['code'],
          redirect_uri: callback_url,
          client_id: options.client_id
        }.merge(token_params).merge(client_assertion_params)
        handler = OmniAuth::Atproto::DpopHandler.new(@dpop_key)
        handler.nonce = @dpop_nonce if @dpop_nonce
        response = login_step(:invalid_credentials) do
          handler.make_request(
            options.client_options.token_url,
            :post,
            headers: {'Content-Type' => 'application/x-www-form-urlencoded'},
            body: URI.encode_www_form(params)
          )
        end
        # The token has to be for the account the handle resolved to, be DPoP bound and grant atproto
        raise LoginError.new(:did_mismatch, "Token is for #{response['sub'].inspect}, not #{@expected_did}") unless response['sub'] == @expected_did
        raise LoginError.new(:invalid_token_type, "Token type is #{response['token_type'].inspect}") unless response['token_type'] == 'DPoP'
        raise LoginError.new(:invalid_scope, "Token scope #{response['scope'].inspect} lacks atproto") unless response['scope'].to_s.split.include?('atproto')

        token = ::OAuth2::AccessToken.from_hash(client, response)
        # Never let the dependency try to refresh without the client assertion and DPoP proof
        raise LoginError.new(:token_expired, 'The token was already expired') if token.expires? && token.expired?

        token
      end

      # Pushes the authorization request to the server (PAR, which atproto requires),
      # so the browser only carries a reference to it
      def pushed_authorization_url(authorization_info, params)
        params = {
          response_type: 'code',
          client_id: options.client_id,
          redirect_uri: callback_url
        }.merge(params)

        handler = OmniAuth::Atproto::DpopHandler.new(@dpop_key)
        response = login_step(:pushed_authorization_failed) do
          handler.make_request(
            authorization_info['pushed_authorization_request_endpoint'],
            :post,
            headers: {'Content-Type' => 'application/x-www-form-urlencoded'},
            body: URI.encode_www_form(params.merge(client_assertion_params))
          )
        end
        request_uri = response['request_uri'] or raise LoginError.new(:pushed_authorization_failed, 'No request_uri in response')
        # The token request can reuse this nonce instead of asking for another
        authorization_info['dpop_nonce'] = handler.nonce if handler.nonce

        authorization_url = URI.parse(options.client_options.authorize_url)
        authorization_url.query = URI.encode_www_form(client_id: options.client_id, request_uri: request_uri)
        authorization_url.to_s
      end

      def dpop_key_from(authorization_info)
        OpenSSL::PKey::EC.new(authorization_info.fetch('dpop_key').to_s.unpack1('m0'))
      rescue KeyError, TypeError, ArgumentError, OpenSSL::OpenSSLError
        raise LoginError.new(:missing_authorization_info, 'No DPoP key for this sign in')
      end

      # The account's DID document, or nil if it can't be fetched now
      def did_document
        return @did_document if defined?(@did_document)

        @did_document = begin
          OmniAuth::Atproto::Resolver.new.resolve_did(access_token.params['sub'])
        rescue StandardError
          nil
        end
      end

      # The handle the DID claims, if it resolves back to the DID. The user may have
      # signed in to a different account than the handle they typed.
      def verified_handle
        @verified_handle ||= OmniAuth::Atproto::Resolver.new.get_verified_handle(did_document) if did_document
      rescue StandardError
        nil
      end

      def discover_authorization_server(handle)
        raise LoginError.new(:missing_handle, 'Handle parameter is missing') if handle.empty?

        did, pds_endpoint = login_step(:unknown_handle) { resolve_pds(handle) }
        issuer = login_step(:invalid_auth_server) { get_authorization_server(pds_endpoint) }
        login_step(:invalid_metadata) { get_authorization_data(issuer) }.merge('did' => did, 'pds' => pds_endpoint)
      end

      # Each step follows documents found from user input, so any failure fails the login
      def login_step(key)
        yield
      rescue StandardError => e
        raise LoginError.new(key, e.message)
      end

      def use_authorization_server(authorization_info)
        options.client_options.site = authorization_info['issuer']
        options.client_options.authorize_url = authorization_info['authorization_endpoint']
        options.client_options.token_url = authorization_info['token_endpoint']
      end
    end
  end
end
