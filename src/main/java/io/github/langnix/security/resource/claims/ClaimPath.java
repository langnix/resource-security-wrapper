package io.github.langnix.security.resource.claims;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import lombok.AccessLevel;
import lombok.EqualsAndHashCode;
import lombok.RequiredArgsConstructor;

/**
 * Path to a (possibly nested) claim.
 * <p>
 * A dot separates nesting levels: {@code realm_access.roles} selects the entry
 * {@code roles} of the object {@code realm_access}. An escaped dot is part of the
 * name: {@code https://example\.com/roles} selects the top-level claim
 * {@code https://example.com/roles}. A literal backslash is written as {@code \\}.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
public final class ClaimPath {

    private final String expression;

    /** Equality is based on the segments only, not on how they were written. */
    @EqualsAndHashCode.Include
    private final List<String> segments;

    /**
     * Parses a claim path expression.
     *
     * @throws IllegalArgumentException if the expression is empty, contains an empty
     *         segment (e.g. {@code a..b}), an unknown escape sequence or ends with a
     *         single backslash
     */
    public static ClaimPath parse(String expression) {
        if (expression == null || expression.isEmpty()) {
            throw new IllegalArgumentException("Claim path must not be empty");
        }
        List<String> segments = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < expression.length(); i++) {
            char c = expression.charAt(i);
            if (c == '\\') {
                if (i + 1 >= expression.length()) {
                    throw new IllegalArgumentException("Claim path '" + expression + "' ends with an incomplete escape");
                }
                char next = expression.charAt(++i);
                if (next != '.' && next != '\\') {
                    throw new IllegalArgumentException(
                            "Claim path '" + expression + "' contains unknown escape '\\" + next + "'");
                }
                current.append(next);
            }
            else if (c == '.') {
                addSegment(expression, segments, current);
                current.setLength(0);
            }
            else {
                current.append(c);
            }
        }
        addSegment(expression, segments, current);
        return new ClaimPath(expression, List.copyOf(segments));
    }

    private static void addSegment(String expression, List<String> segments, StringBuilder segment) {
        if (segment.isEmpty()) {
            throw new IllegalArgumentException("Claim path '" + expression + "' contains an empty segment");
        }
        segments.add(segment.toString());
    }

    /** The unescaped names of the nesting levels, outermost first. */
    public List<String> segments() {
        return segments;
    }

    /**
     * Looks up the claim. Returns empty if a level is missing or an intermediate
     * value is not an object.
     */
    public Optional<Object> resolve(Map<String, ?> claims) {
        Object current = claims;
        for (String segment : segments) {
            if (!(current instanceof Map<?, ?> map)) {
                return Optional.empty();
            }
            current = map.get(segment);
        }
        return Optional.ofNullable(current);
    }

    @Override
    public String toString() {
        return expression;
    }
}
