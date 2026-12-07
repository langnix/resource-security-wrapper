package io.github.langnix.security.resource.idp;

import java.text.ParseException;
import java.util.Objects;

import com.nimbusds.jwt.JWTParser;
import lombok.extern.slf4j.Slf4j;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;

/**
 * {@link IdentityProvider} for a standard JWT issuer. Responsibility is decided by
 * the (unverified) {@code iss} claim; validation is delegated to Spring Security's
 * {@link JwtAuthenticationProvider}.
 */
@Slf4j
public class JwtIdentityProvider implements IdentityProvider {

    private final String id;
    private final String issuer;
    private final JwtAuthenticationProvider delegate;

    public JwtIdentityProvider(String id, String issuer, JwtDecoder decoder) {
        this(id, issuer, decoder, new JwtAuthenticationConverter());
    }

    public JwtIdentityProvider(String id, String issuer, JwtDecoder decoder,
            Converter<Jwt, ? extends AbstractAuthenticationToken> authenticationConverter) {
        this.id = Objects.requireNonNull(id, "id");
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.delegate = new JwtAuthenticationProvider(decoder);
        this.delegate.setJwtAuthenticationConverter(authenticationConverter);
    }

    @Override
    public String id() {
        return id;
    }

    public String issuer() {
        return issuer;
    }

    @Override
    public boolean supports(String bearerToken) {
        String tokenIssuer;
        try {
            tokenIssuer = JWTParser.parse(bearerToken).getJWTClaimsSet().getIssuer();
        }
        catch (ParseException | RuntimeException ex) {
            log.trace("idp={} does not support the token: not a JWT", id);
            return false;
        }
        boolean supported = issuer.equals(tokenIssuer);
        if (log.isTraceEnabled()) {
            log.trace("idp={} {} the token: token issuer={}, expected issuer={}", id,
                    supported ? "supports" : "does not support", AuthenticationLogSupport.sanitize(tokenIssuer),
                    issuer);
        }
        return supported;
    }

    @Override
    public Authentication authenticate(String bearerToken) {
        return delegate.authenticate(new BearerTokenAuthenticationToken(bearerToken));
    }
}
