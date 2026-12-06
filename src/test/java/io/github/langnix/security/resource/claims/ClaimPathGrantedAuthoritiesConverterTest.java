package io.github.langnix.security.resource.claims;

import java.util.Collection;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.assertj.core.api.Assertions.assertThat;

class ClaimPathGrantedAuthoritiesConverterTest {

    @Test
    void readsNestedArray() {
        Jwt jwt = jwt(Map.of("realm_access", Map.of("roles", List.of("admin", "user"))));

        assertThat(names(converter("realm_access.roles").convert(jwt))).containsExactly("ROLE_admin", "ROLE_user");
    }

    @Test
    void readsClaimWithDotInName() {
        Jwt jwt = jwt(Map.of("https://example.com/roles", List.of("admin")));

        assertThat(names(converter("https://example\\.com/roles").convert(jwt))).containsExactly("ROLE_admin");
    }

    @Test
    void splitsStringAtWhitespace() {
        Jwt jwt = jwt(Map.of("roles", " admin  user "));

        assertThat(names(converter("roles").convert(jwt))).containsExactly("ROLE_admin", "ROLE_user");
    }

    @Test
    void missingClaimYieldsNoAuthorities() {
        assertThat(converter("realm_access.roles").convert(jwt(Map.of("other", "x")))).isEmpty();
    }

    @Test
    void customPrefix() {
        var converter = new ClaimPathGrantedAuthoritiesConverter(ClaimPath.parse("roles"), "");

        assertThat(names(converter.convert(jwt(Map.of("roles", List.of("admin")))))).containsExactly("admin");
    }

    @Test
    void worksOnPlainClaimMaps() {
        assertThat(names(converter("a.b").authorities(Map.of("a", Map.of("b", List.of("x")))))).containsExactly("ROLE_x");
    }

    private static ClaimPathGrantedAuthoritiesConverter converter(String path) {
        return new ClaimPathGrantedAuthoritiesConverter(ClaimPath.parse(path));
    }

    private static Collection<String> names(Collection<GrantedAuthority> authorities) {
        return AuthorityUtils.authorityListToSet(authorities).stream().sorted().toList();
    }

    private static Jwt jwt(Map<String, Object> claims) {
        Jwt.Builder builder = Jwt.withTokenValue("token").header("alg", "none").subject("alice");
        claims.forEach(builder::claim);
        return builder.build();
    }
}
