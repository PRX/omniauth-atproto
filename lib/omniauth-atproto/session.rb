module OmniAuth
  module Atproto
    # Keeps authorization requests by OAuth state, so several can be in progress
    module Session
      MAX_STORED_SIGN_INS = 5

    private

      def store_authorization_info(state, authorization_info)
        stored = session['authorization_info']
        stored = {} unless stored.is_a?(Hash)
        stored[state.to_s] = authorization_info.merge('dpop_key' => [@dpop_key.to_der].pack('m0'))
        session['authorization_info'] = stored.to_a.last(MAX_STORED_SIGN_INS).to_h
      end

      def authorization_info_for(state)
        stored = session['authorization_info']
        stored[state] if stored.is_a?(Hash) && !state.empty?
      end

      def forget_authorization_info(state)
        stored = session['authorization_info']
        return unless stored.is_a?(Hash)

        stored.delete(state)
        if stored.empty?
          session.delete('authorization_info')
        else
          session['authorization_info'] = stored
        end
      end
    end
  end
end
