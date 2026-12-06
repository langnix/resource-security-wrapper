package io.github.langnix.security.resource.idp;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * One identity provider (IdP) that can validate bearer tokens.
 * <p>
 * Standard OIDC/JWT issuers are configured via properties and backed by
 * {@link JwtIdentityProvider}. Non-standard IdPs (opaque tokens, proprietary
 * formats, legacy SSO) are plugged in by registering an implementation of this
 * interface as a Spring bean.
 */
public interface IdentityProvider {

    /** Stable id of this IdP, used in logs and configuration. */
    String id();

    /**
     * Cheap check whether this IdP is responsible for the given token, e.g. by
     * looking at the {@code iss} claim or a token prefix. Must not validate the
     * signature and must not throw.
     */
    boolean supports(String bearerToken);

    /**
     * Fully validates the token and returns an authenticated {@link Authentication}.
     *
     * @throws AuthenticationException if the token is invalid
     */
    Authentication authenticate(String bearerToken) throws AuthenticationException;
}
