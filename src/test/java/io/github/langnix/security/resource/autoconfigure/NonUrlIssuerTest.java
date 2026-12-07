package io.github.langnix.security.resource.autoconfigure;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import io.github.langnix.security.resource.idp.JwtIdentityProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * End-to-end: JWT IdPs whose {@code iss} is not a URL, with keys loaded from a JWK
 * set URI, as configured via properties.
 */
class NonUrlIssuerTest {

    private static HttpServer server;

    private static RSAPrivateKey privateKey;

    private static String jwkSetUri;

    @BeforeAll
    static void startJwkSetServer() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var keyPair = generator.generateKeyPair();
        privateKey = (RSAPrivateKey) keyPair.getPrivate();
        byte[] jwkSet = new JWKSet(new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).keyID("k1").build())
            .toString()
            .getBytes(StandardCharsets.UTF_8);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/keys", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, jwkSet.length);
            exchange.getResponseBody().write(jwkSet);
            exchange.close();
        });
        server.start();
        jwkSetUri = "http://127.0.0.1:" + server.getAddress().getPort() + "/keys";
    }

    @AfterAll
    static void stopJwkSetServer() {
        server.stop(0);
    }

    @ParameterizedTest
    @ValueSource(strings = { "my-legacy-idp", "urn:example:idp", "Legacy IdP", "Issuer: X y",
            "https://sso.example.com/realms/a" })
    void authenticatesTokenOfItsIssuer(String issuer) throws Exception {
        JwtIdentityProvider idp = idp(issuer);
        String token = token(issuer);

        assertThat(idp.supports(token)).isTrue();
        var authentication = (JwtAuthenticationToken) idp.authenticate(token);
        assertThat(authentication.getName()).isEqualTo("alice");
        assertThat(authentication.getToken().getClaimAsString("iss")).isEqualTo(issuer);
    }

    @ParameterizedTest
    @ValueSource(strings = { "my-legacy-idp", "Issuer: X y" })
    void rejectsTokenOfOtherIssuer(String issuer) throws Exception {
        JwtIdentityProvider idp = idp(issuer);
        String token = token(issuer + "-other");

        assertThat(idp.supports(token)).isFalse();
        assertThatThrownBy(() -> idp.authenticate(token)).isInstanceOf(InvalidBearerTokenException.class)
            .hasMessageContaining("iss");
    }

    private static JwtIdentityProvider idp(String issuer) {
        return ResourceSecurityAutoConfiguration.jwtIdentityProvider("legacy",
                new ResourceSecurityProperties.JwtIdp(issuer, null, jwkSetUri, List.of(), null, "ROLE_"));
    }

    private static String token(String issuer) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(),
                new JWTClaimsSet.Builder().issuer(issuer)
                    .subject("alice")
                    .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                    .build());
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }
}
