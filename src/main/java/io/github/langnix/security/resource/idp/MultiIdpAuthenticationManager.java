package io.github.langnix.security.resource.idp;

import java.util.List;
import java.util.Map;

import lombok.extern.slf4j.Slf4j;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

import static io.github.langnix.security.resource.idp.AuthenticationLogSupport.NONE;
import static io.github.langnix.security.resource.idp.AuthenticationLogSupport.attribute;

/**
 * Routes a bearer token to the first {@link IdentityProvider} that
 * {@linkplain IdentityProvider#supports(String) supports} it.
 * <p>
 * Logs the outcome of every authentication, for standard and custom IdPs alike:
 * <ul>
 * <li>INFO on success with IdP, issuer, subject, username, client and authorities
 * (DEBUG adds {@code jti} and {@code exp}),</li>
 * <li>WARN if the token is rejected, with the reason; DEBUG adds the stack trace,</li>
 * <li>ERROR with stack trace if the IdP could not validate the token for technical
 * reasons, e.g. because its keys could not be loaded.</li>
 * </ul>
 * The token itself is never logged, only a short SHA-256 fingerprint.
 */
@Slf4j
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
                return authenticate(idp, token);
            }
        }
        if (log.isWarnEnabled()) {
            AuthenticationLogSupport.TokenInfo info = AuthenticationLogSupport.inspect(token);
            log.warn("Authentication rejected: no identity provider supports the token "
                    + "(format={}, issuer={}, token={}, configured={})", info.format(), info.issuer(),
                    AuthenticationLogSupport.fingerprint(token),
                    identityProviders.stream().map(IdentityProvider::id).toList());
        }
        throw new InvalidBearerTokenException("No identity provider accepts this token");
    }

    private Authentication authenticate(IdentityProvider idp, String token) {
        Authentication result;
        try {
            result = idp.authenticate(token);
        }
        catch (AuthenticationServiceException ex) {
            log.error("Authentication failed: idp={} token={}, identity provider unavailable: {}", idp.id(),
                    AuthenticationLogSupport.fingerprint(token), AuthenticationLogSupport.cause(ex), ex);
            throw ex;
        }
        catch (AuthenticationException ex) {
            String fingerprint = AuthenticationLogSupport.fingerprint(token);
            log.warn("Authentication rejected: idp={} token={} reason={} cause=\"{}\"", idp.id(), fingerprint,
                    AuthenticationLogSupport.reason(ex), AuthenticationLogSupport.cause(ex));
            log.debug("Authentication rejected: idp={} token={}, stack trace", idp.id(), fingerprint, ex);
            throw ex;
        }
        catch (RuntimeException ex) {
            log.error("Authentication failed: idp={} token={}, unexpected error: {}", idp.id(),
                    AuthenticationLogSupport.fingerprint(token), AuthenticationLogSupport.cause(ex), ex);
            throw ex;
        }
        logSuccess(idp, token, result);
        return result;
    }

    private static void logSuccess(IdentityProvider idp, String token, Authentication result) {
        if (result == null || !log.isInfoEnabled()) {
            return;
        }
        Map<String, Object> attributes = AuthenticationLogSupport.attributes(result);
        String issuer = attribute(attributes, "iss");
        if (NONE.equals(issuer) && idp instanceof JwtIdentityProvider jwtIdp) {
            issuer = AuthenticationLogSupport.sanitize(jwtIdp.issuer());
        }
        String subject = attribute(attributes, "sub");
        if (NONE.equals(subject)) {
            subject = AuthenticationLogSupport.sanitize(result.getName());
        }
        String fingerprint = AuthenticationLogSupport.fingerprint(token);
        log.info("Authentication succeeded: idp={} issuer={} subject={} username={} client={} authorities={} token={}",
                idp.id(), issuer, subject, attribute(attributes, "preferred_username"),
                attribute(attributes, "azp", "client_id"), AuthenticationLogSupport.authorities(result), fingerprint);
        log.debug("Authentication details: idp={} token={} jti={} exp={}", idp.id(), fingerprint,
                attribute(attributes, "jti"), attribute(attributes, "exp"));
    }
}
