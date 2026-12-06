package io.github.langnix.security.resource.idp;

import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import com.nimbusds.jose.JWSAlgorithm;
import io.github.langnix.security.resource.claims.ClaimPath;
import io.github.langnix.security.resource.claims.ClaimPathGrantedAuthoritiesConverter;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtIdentityProviderTest {

    private static final String ISSUER = "https://idp.example.com";

    private RSAPrivateKey privateKey;

    private RSAPublicKey publicKey;

    private JwtIdentityProvider idp;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var keyPair = generator.generateKeyPair();
        privateKey = (RSAPrivateKey) keyPair.getPrivate();
        publicKey = (RSAPublicKey) keyPair.getPublic();
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(publicKey).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));
        idp = new JwtIdentityProvider("test", ISSUER, decoder);
    }

    @Test
    void supportsOnlyTokensOfItsIssuer() throws Exception {
        assertThat(idp.supports(token(ISSUER))).isTrue();
        assertThat(idp.supports(token("https://other.example.com"))).isFalse();
        assertThat(idp.supports("not-a-jwt")).isFalse();
    }

    @Test
    void authenticatesValidToken() throws Exception {
        Authentication authentication = idp.authenticate(token(ISSUER));

        assertThat(authentication.isAuthenticated()).isTrue();
        assertThat(authentication.getName()).isEqualTo("alice");
    }

    @Test
    void rejectsTamperedToken() throws Exception {
        String token = token(ISSUER);
        String tampered = token.substring(0, token.length() - 4) + "AAAA";

        assertThatThrownBy(() -> idp.authenticate(tampered)).isInstanceOf(InvalidBearerTokenException.class);
    }

    @Test
    void mapsRolesFromNestedClaimOfSignedToken() throws Exception {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(publicKey).build();
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(
                new ClaimPathGrantedAuthoritiesConverter(ClaimPath.parse("resource_access.my\\.api.roles")));
        JwtIdentityProvider withRoles = new JwtIdentityProvider("test", ISSUER, decoder, converter);
        String token = token(ISSUER, Map.of("resource_access", Map.of("my.api", Map.of("roles", List.of("admin")))));

        Authentication authentication = withRoles.authenticate(token);

        assertThat(AuthorityUtils.authorityListToSet(authentication.getAuthorities())).contains("ROLE_admin");
    }

    private String token(String issuer) throws Exception {
        return token(issuer, Map.of());
    }

    private String token(String issuer, Map<String, Object> extraClaims) throws Exception {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
        extraClaims.forEach(builder::claim);
        JWTClaimsSet claims = builder.issuer(issuer)
            .subject("alice")
            .issueTime(new Date())
            .expirationTime(Date.from(Instant.now().plusSeconds(300)))
            .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }
}
