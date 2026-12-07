package io.github.langnix.security.resource.claims;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class ClaimPathTest {

    @Test
    void simpleName() {
        assertThat(ClaimPath.parse("roles").segments()).containsExactly("roles");
    }

    @Test
    void dotSeparatesNestingLevels() {
        assertThat(ClaimPath.parse("resource_access.my-api.roles").segments())
            .containsExactly("resource_access", "my-api", "roles");
    }

    @Test
    void escapedDotIsPartOfTheName() {
        assertThat(ClaimPath.parse("a\\.b").segments()).containsExactly("a.b");
        assertThat(ClaimPath.parse("https://example\\.com/claims.roles").segments())
            .containsExactly("https://example.com/claims", "roles");
    }

    @Test
    void escapedBackslash() {
        assertThat(ClaimPath.parse("a\\\\.b").segments()).containsExactly("a\\", "b");
        assertThat(ClaimPath.parse("a\\\\\\.b").segments()).containsExactly("a\\.b");
    }

    @ParameterizedTest
    @ValueSource(strings = { "", ".", "a.", ".a", "a..b", "a\\", "a\\b" })
    void rejectsInvalidPaths(String expression) {
        assertThatIllegalArgumentException().isThrownBy(() -> ClaimPath.parse(expression));
    }

    @Test
    void resolvesNestedClaim() {
        Map<String, Object> claims = Map.of("a", Map.of("b", List.of("x")));

        assertThat(ClaimPath.parse("a.b").resolve(claims)).contains(List.of("x"));
    }

    @Test
    void escapedPathResolvesTopLevelClaimWithDotInName() {
        Map<String, Object> claims = Map.of("a.b", "flat", "a", Map.of("b", "nested"));

        assertThat(ClaimPath.parse("a\\.b").resolve(claims)).contains("flat");
        assertThat(ClaimPath.parse("a.b").resolve(claims)).contains("nested");
    }

    @Test
    void missingOrNonObjectIntermediateResolvesToEmpty() {
        Map<String, Object> claims = Map.of("a", "not-an-object");

        assertThat(ClaimPath.parse("a.b").resolve(claims)).isEmpty();
        assertThat(ClaimPath.parse("x.y").resolve(claims)).isEmpty();
    }

    @Test
    void equalsAndHashCodeDependOnSegmentsOnly() {
        ClaimPath path = ClaimPath.parse("realm_access.roles");

        assertThat(path).isEqualTo(ClaimPath.parse("realm_access.roles"))
            .hasSameHashCodeAs(ClaimPath.parse("realm_access.roles"))
            .isNotEqualTo(ClaimPath.parse("realm_access.groups"))
            .isNotEqualTo(ClaimPath.parse("realm_access\\.roles"));
        assertThat(ClaimPath.parse("a\\.b")).isNotEqualTo(ClaimPath.parse("a.b"));
        assertThat(path.toString()).isEqualTo("realm_access.roles");
    }
}
