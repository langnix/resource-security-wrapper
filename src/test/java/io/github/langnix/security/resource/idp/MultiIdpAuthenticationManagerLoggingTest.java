package io.github.langnix.security.resource.idp;

import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;

import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(OutputCaptureExtension.class)
class MultiIdpAuthenticationManagerLoggingTest {

    private static final String ISSUER = "https://idp.example.com";

    private static RSAPrivateKey privateKey;

    private static MultiIdpAuthenticationManager manager;

    @BeforeAll
    static void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var keyPair = generator.generateKeyPair();
        privateKey = (RSAPrivateKey) keyPair.getPrivate();
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey((RSAPublicKey) keyPair.getPublic()).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(ISSUER),
                new JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains("my-api"))));
        manager = new MultiIdpAuthenticationManager(List.of(new JwtIdentityProvider("keycloak", ISSUER, decoder),
                new FixedIdp("legacy", "LEG-ok", null), new FixedIdp("broken", "BRK-",
                        new AuthenticationServiceException("JWK set not reachable"))));
    }

    @Test
    void logsIssuerAndUserInfoOnSuccess(CapturedOutput output) throws Exception {
        String token = token(ISSUER, "my-api", Instant.now().plusSeconds(300),
                Map.of("preferred_username", "alice.doe", "azp", "frontend", "scope", "read"));

        Logger logger = (Logger) LoggerFactory.getLogger(MultiIdpAuthenticationManager.class);
        Level level = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        try {
            manager.authenticate(new BearerTokenAuthenticationToken(token));
        }
        finally {
            logger.setLevel(level);
        }

        assertThat(output).contains("INFO", "Authentication succeeded: idp=keycloak issuer=" + ISSUER
                + " subject=alice username=alice.doe client=frontend authorities=[FACTOR_BEARER, SCOPE_read] token=sha256:");
        assertThat(output).contains("Authentication details: idp=keycloak", "jti=-", "exp=");
        assertThat(output).doesNotContain(token);
    }

    @Test
    void logsSubjectOfCustomIdp(CapturedOutput output) {
        manager.authenticate(new BearerTokenAuthenticationToken("LEG-ok"));

        assertThat(output).contains(
                "Authentication succeeded: idp=legacy issuer=- subject=legacy-user username=- client=- "
                        + "authorities=[ROLE_USER]");
        assertThat(output).doesNotContain("LEG-ok");
    }

    @Test
    void logsEveryFailedValidationAsWarning(CapturedOutput output) throws Exception {
        String token = token(ISSUER, "other-api", Instant.now().minusSeconds(3600), Map.of());

        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(token)))
            .isInstanceOf(org.springframework.security.oauth2.server.resource.InvalidBearerTokenException.class);

        assertThat(output).contains("WARN", "Authentication rejected: idp=keycloak token=sha256:",
                "reason=invalid_token", "Jwt expired at", "The aud claim is not valid");
        assertThat(output).doesNotContain(token);
    }

    @Test
    void logsWarningIfSignatureIsInvalid(CapturedOutput output) throws Exception {
        String token = token(ISSUER, "my-api", Instant.now().plusSeconds(300), Map.of());
        String tampered = token.substring(0, token.length() - 4) + "AAAA";

        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(tampered)));

        assertThat(output).contains("WARN", "Authentication rejected: idp=keycloak", "reason=invalid_token",
                "signature");
        assertThat(output).doesNotContain(tampered);
    }

    @Test
    void logsUnverifiedIssuerIfNoIdpSupportsJwt(CapturedOutput output) throws Exception {
        String token = token("https://unknown.example.com", "my-api", Instant.now().plusSeconds(300), Map.of());

        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(token)));

        assertThat(output).contains("WARN", "Authentication rejected: no identity provider supports the token "
                + "(format=jwt, issuer=https://unknown.example.com, token=sha256:",
                "configured=[keycloak, legacy, broken])");
        assertThat(output).doesNotContain(token);
    }

    @Test
    void logsFormatIfNoIdpSupportsOpaqueToken(CapturedOutput output) {
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken("secret-opaque")));

        assertThat(output).contains("(format=opaque, issuer=-, token=sha256:");
        assertThat(output).doesNotContain("secret-opaque");
    }

    @Test
    void stripsLineBreaksFromUnverifiedValues(CapturedOutput output) throws Exception {
        String token = token("https://evil.example.com\nINFO Authentication succeeded: forged", "my-api",
                Instant.now().plusSeconds(300), Map.of());

        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken(token)));

        assertThat(output).contains("issuer=https://evil.example.com_INFO Authentication succeeded: forged");
        assertThat(output.getOut().lines().filter(line -> line.startsWith("INFO Authentication"))).isEmpty();
    }

    @Test
    void logsErrorIfIdpIsUnavailable(CapturedOutput output) {
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken("BRK-1")))
            .isInstanceOf(AuthenticationServiceException.class);

        assertThat(output).contains("ERROR", "Authentication failed: idp=broken token=sha256:",
                "identity provider unavailable: JWK set not reachable", "at io.github.langnix");
        assertThat(output).doesNotContain("BRK-1");
    }

    @Test
    void sanitizeTruncatesLongValues() {
        String sanitized = AuthenticationLogSupport.sanitize("x".repeat(500));

        assertThat(sanitized).hasSize(AuthenticationLogSupport.MAX_LENGTH + 3).endsWith("...");
    }

    private static String token(String issuer, String audience, Instant expiresAt, Map<String, Object> extraClaims)
            throws Exception {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
        extraClaims.forEach(builder::claim);
        JWTClaimsSet claims = builder.issuer(issuer)
            .subject("alice")
            .audience(audience)
            .issueTime(Date.from(expiresAt.minusSeconds(600)))
            .expirationTime(Date.from(expiresAt))
            .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }

    /** Custom IdP accepting tokens with a prefix, or failing with the given exception. */
    record FixedIdp(String id, String prefix, RuntimeException failure) implements IdentityProvider {

        @Override
        public boolean supports(String bearerToken) {
            return bearerToken.startsWith(prefix);
        }

        @Override
        public Authentication authenticate(String bearerToken) {
            if (failure != null) {
                throw failure;
            }
            return new TestingAuthenticationToken(id + "-user", null, "ROLE_USER");
        }
    }
}
