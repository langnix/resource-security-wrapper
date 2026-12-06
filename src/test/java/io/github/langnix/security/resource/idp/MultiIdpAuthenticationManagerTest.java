package io.github.langnix.security.resource.idp;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MultiIdpAuthenticationManagerTest {

    private final MultiIdpAuthenticationManager manager = new MultiIdpAuthenticationManager(
            List.of(new PrefixIdp("legacy", "LEG-"), new PrefixIdp("partner", "PRT-")));

    @Test
    void routesTokenToFirstSupportingIdp() {
        Authentication result = manager.authenticate(new BearerTokenAuthenticationToken("PRT-alice"));

        assertThat(result.getName()).isEqualTo("partner:PRT-alice");
        assertThat(result.isAuthenticated()).isTrue();
    }

    @Test
    void rejectsTokenNoIdpSupports() {
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken("unknown")))
            .isInstanceOf(InvalidBearerTokenException.class);
    }

    @Test
    void ignoresNonBearerAuthentication() {
        assertThat(manager.authenticate(new TestingAuthenticationToken("u", "p"))).isNull();
    }

    /** Example of a non-standard IdP recognising its tokens by prefix. */
    record PrefixIdp(String id, String prefix) implements IdentityProvider {

        @Override
        public boolean supports(String bearerToken) {
            return bearerToken.startsWith(prefix);
        }

        @Override
        public Authentication authenticate(String bearerToken) {
            return new TestingAuthenticationToken(id + ":" + bearerToken, null, "ROLE_USER");
        }
    }
}
