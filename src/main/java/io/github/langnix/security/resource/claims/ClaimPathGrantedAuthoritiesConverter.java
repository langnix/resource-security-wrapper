package io.github.langnix.security.resource.claims;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Reads roles from the claim at a {@link ClaimPath} and turns each into a
 * {@link GrantedAuthority} with a prefix (default {@code ROLE_}).
 * <p>
 * The claim may be a JSON array or a string; a string is split at whitespace.
 * A missing claim yields no authorities.
 */
public class ClaimPathGrantedAuthoritiesConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

    public static final String DEFAULT_PREFIX = "ROLE_";

    private final ClaimPath path;
    private final String prefix;

    public ClaimPathGrantedAuthoritiesConverter(ClaimPath path) {
        this(path, DEFAULT_PREFIX);
    }

    public ClaimPathGrantedAuthoritiesConverter(ClaimPath path, String prefix) {
        this.path = Objects.requireNonNull(path, "path");
        this.prefix = Objects.requireNonNull(prefix, "prefix");
    }

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        return authorities(jwt.getClaims());
    }

    /** Variant for non-JWT tokens, e.g. introspection results of custom IdPs. */
    public Collection<GrantedAuthority> authorities(Map<String, ?> claims) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        for (String role : roles(path.resolve(claims).orElse(null))) {
            authorities.add(new SimpleGrantedAuthority(prefix + role));
        }
        return authorities;
    }

    private static List<String> roles(Object value) {
        List<String> roles = new ArrayList<>();
        if (value instanceof Collection<?> collection) {
            for (Object element : collection) {
                if (element != null && !element.toString().isBlank()) {
                    roles.add(element.toString().strip());
                }
            }
        }
        else if (value instanceof String string) {
            for (String role : string.strip().split("\\s+")) {
                if (!role.isEmpty()) {
                    roles.add(role);
                }
            }
        }
        return roles;
    }
}
