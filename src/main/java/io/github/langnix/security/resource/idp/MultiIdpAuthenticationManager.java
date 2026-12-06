package io.github.langnix.security.resource.idp;

import java.util.List;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

/**
 * Routes a bearer token to the first {@link IdentityProvider} that
 * {@linkplain IdentityProvider#supports(String) supports} it.
 */
public class MultiIdpAuthenticationManager implements AuthenticationManager {

    private final List<IdentityProvider> identityProviders;

    public MultiIdpAuthenticationManager(List<IdentityProvider> identityProviders) {
        this.identityProviders = List.copyOf(identityProviders);
    }

    public List<IdentityProvider> identityProviders() {
        return identityProviders;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        if (!(authentication instanceof BearerTokenAuthenticationToken bearer)) {
            return null;
        }
        String token = bearer.getToken();
        for (IdentityProvider idp : identityProviders) {
            if (idp.supports(token)) {
                return idp.authenticate(token);
            }
        }
        throw new InvalidBearerTokenException("No identity provider accepts this token");
    }
}
