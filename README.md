# resource-security-wrapper

Wrapper um Spring Security zur vereinfachten Konfiguration von Resource Servern,
die Tokens von **mehreren Identity Providern (IdPs)** akzeptieren, auch von
**nicht standardkonformen IdPs**.

- Java 21, Spring Boot 4.2, Spring Security 7.2, Gradle 9.9 (Groovy DSL)
- Einbinden als Dependency, Konfiguration über `application.yml`

## Funktionsweise

Jeder eingehende Bearer-Token wird an den ersten `IdentityProvider` weitergereicht,
der ihn per `supports(token)` für sich beansprucht:

1. **Standard-IdPs (JWT/OIDC)** werden per Property konfiguriert. Zuständig ist der
   IdP, dessen `issuer` zum `iss`-Claim des Tokens passt. Die Validierung
   (Signatur, Ablauf, Issuer, optional Audience) übernimmt Spring Security.
2. **Nicht standardkonforme IdPs** werden als Spring-Bean registriert, die
   `IdentityProvider` implementiert, und können Tokens beliebig prüfen
   (z. B. opake Tokens per Introspection oder proprietäre Formate).

## Konfiguration

```yaml
resource-security:
  public-paths: /actuator/health
  idps:
    keycloak:
      issuer: https://sso.example.com/realms/demo
      audiences: my-api
      roles-claim: realm_access.roles
    entra:
      issuer: https://login.microsoftonline.com/<tenant>/v2.0
      jwk-set-uri: https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys
    legacy:
      issuer: my-legacy-idp            # iss ist keine URL
      jwk-set-uri: https://legacy.example.com/keys
```

| Property | Bedeutung |
|---|---|
| `resource-security.enabled` | Wrapper aktivieren (Default `true`) |
| `resource-security.public-paths` | Pfade ohne Authentifizierung |
| `resource-security.idps.<id>.issuer` | erwarteter `iss`-Claim, Pflicht; beliebiger String (siehe unten) |
| `resource-security.idps.<id>.issuer-uri` | veralteter Alias für `issuer` |
| `resource-security.idps.<id>.jwk-set-uri` | sonst OIDC-Discovery über `issuer`; Pflicht, wenn `issuer` keine http(s)-URL ist |
| `resource-security.idps.<id>.audiences` | optional, akzeptierte `aud`-Werte |
| `resource-security.idps.<id>.roles-claim` | optional, Claim, aus dem die Rollen geladen werden (siehe unten) |
| `resource-security.idps.<id>.role-prefix` | Präfix der Rollen-Authorities (Default `ROLE_`) |

### Issuer ohne URL

Manche IdPs setzen als `iss` keine URL, sondern einen beliebigen String, z. B.
`my-legacy-idp` oder `urn:example:idp`. Solche IdPs werden wie alle anderen
konfiguriert. Der `iss`-Claim wird exakt als String verglichen (RFC 7519), auch
Werte mit Leerzeichen oder Doppelpunkt (`Issuer: X y`) sind möglich.

- Ohne URL ist keine OIDC-Discovery möglich, deshalb ist `jwk-set-uri` dann Pflicht.
  Fehlt sie, startet die Anwendung nicht und nennt die fehlende Property.
- `Jwt#getIssuer()` liefert eine `URL` und wirft bei solchen Tokens eine
  `IllegalArgumentException`. In eigenem Code stattdessen
  `jwt.getClaimAsString("iss")` verwenden.

`issuer-uri` funktioniert weiterhin als veralteter Alias (mit Warnung im Log). Sind
`issuer` und `issuer-uri` mit unterschiedlichen Werten gesetzt, startet die
Anwendung nicht.

### Rollen-Claim

Mit `roles-claim` wird pro IdP festgelegt, aus welchem Claim die Rollen gelesen
werden. Jede Rolle wird zu einer Authority `<role-prefix><Rolle>`, also z. B.
`ROLE_admin`, sodass `hasRole("admin")` funktioniert. Die Scopes (`SCOPE_…`)
bleiben zusätzlich erhalten.

| `roles-claim` | liest |
|---|---|
| `roles` | Claim `roles` |
| `realm_access.roles` | Eintrag `roles` im Objekt `realm_access` |
| `resource_access.my-api.roles` | beliebig tief verschachtelt |
| `https://example\.com/roles` | Claim mit dem Namen `https://example.com/roles` |
| `a\.b.c` | Eintrag `c` im Claim `a.b` |
| `a\\b` | Claim `a\b` (Backslash selbst escapen) |

Der Wert darf ein JSON-Array oder ein String sein; ein String wird an Leerzeichen
getrennt. Fehlt der Claim, bekommt der Nutzer keine Rollen. Ein ungültiger Pfad
(z. B. `a..b`) verhindert den Start mit einer Fehlermeldung.

In YAML den Pfad mit Backslash in einfache Anführungszeichen setzen:
`roles-claim: 'https://example\.com/roles'`. In `.properties`-Dateien muss der
Backslash verdoppelt werden: `…roles-claim=https://example\\.com/roles`.

Eigene IdPs können die Logik über `ClaimPath` und
`ClaimPathGrantedAuthoritiesConverter#authorities(Map)` wiederverwenden.

Die Schlüssel der IdPs werden erst beim ersten Request geladen, damit ein nicht
erreichbarer IdP den Start der Anwendung nicht verhindert.

## Eigener IdP

```java
@Bean
IdentityProvider legacySso(LegacySsoClient client) {
    return new IdentityProvider() {
        public String id() { return "legacy-sso"; }
        public boolean supports(String token) { return token.startsWith("LSSO-"); }
        public Authentication authenticate(String token) { return client.validate(token); }
    };
}
```

## Logging

Jede Authentifizierung wird im `MultiIdpAuthenticationManager` protokolliert, für
Standard- und eigene IdPs gleichermaßen. Die Logger heißen wie die Klassen, das
Log-Level lässt sich also z. B. so einstellen:

```yaml
logging:
  level:
    io.github.langnix.security.resource: DEBUG
```

| Level | Ereignis | Beispiel |
|---|---|---|
| INFO | Erfolg | `Authentication succeeded: idp=keycloak issuer=https://sso.example.com/realms/demo subject=4711 username=alice client=my-frontend authorities=[ROLE_admin, SCOPE_read] token=sha256:1a2b3c4d` |
| WARN | Token abgelehnt | `Authentication rejected: idp=keycloak token=sha256:1a2b3c4d reason=invalid_token cause="Jwt expired at 2026-12-07T07:00:00Z; The aud claim is not valid"` |
| WARN | kein IdP zuständig | `Authentication rejected: no identity provider supports the token (format=jwt, issuer=https://unbekannt.example.com, token=sha256:1a2b3c4d, configured=[keycloak, entra])` |
| ERROR | IdP nicht erreichbar oder unerwarteter Fehler (mit Stacktrace) | `Authentication failed: idp=keycloak token=sha256:1a2b3c4d, identity provider unavailable: …` |
| INFO | Start: konfigurierte IdPs | `Configured JWT identity provider: idp=keycloak issuer=… issuer-type=url jwk-set-uri=(discovery) audiences=[my-api] roles-claim=realm_access.roles` |
| DEBUG | Zusatzinfos | `jti` und `exp` bei Erfolg, Stacktrace bei Ablehnung, fehlender Rollen-Claim |
| TRACE | IdP-Auswahl | welcher IdP einen Token per `supports` beansprucht |

`username` ist `preferred_username`, `client` ist `azp` bzw. `client_id`. Fehlt ein
Wert, steht `-` im Log. Requests ohne Bearer-Token erzeugen keinen Eintrag.

Sensible Daten:

- Der Token selbst, seine Signatur und die vollständigen Claims werden nie geloggt.
  Zur Korrelation dient `token=sha256:…`, die ersten 8 Hex-Zeichen des SHA-256-Hashs.
- `subject` und `username` sind personenbezogene Daten. Wer sie nicht im Log haben
  will, setzt den Logger `io.github.langnix.security.resource.idp.MultiIdpAuthenticationManager`
  auf `WARN`.
- Werte aus Tokens (auch ungeprüfte, z. B. ein fremder `iss`) werden von
  Steuerzeichen und Zeilenumbrüchen bereinigt und auf 200 Zeichen gekürzt, damit
  keine Log-Einträge gefälscht werden können.

## Eigene SecurityFilterChain

Definiert die Anwendung eine eigene `SecurityFilterChain`, tritt die des Wrappers
zurück. Der `MultiIdpAuthenticationManager` kann dann direkt verwendet werden:

```java
http.oauth2ResourceServer(rs -> rs.authenticationManagerResolver(request -> multiIdpAuthenticationManager));
```

## Build

```bash
./gradlew build
```

## Einbinden

Releases werden in [GitHub Packages](https://github.com/langnix/resource-security-wrapper/packages)
veröffentlicht. GitHub Packages verlangt auch zum Lesen ein Token mit Scope `read:packages`:

```groovy
repositories {
    mavenCentral()
    maven {
        url = 'https://maven.pkg.github.com/langnix/resource-security-wrapper'
        credentials {
            username = providers.gradleProperty('gpr.user').orElse(providers.environmentVariable('GITHUB_ACTOR')).get()
            password = providers.gradleProperty('gpr.key').orElse(providers.environmentVariable('GITHUB_TOKEN')).get()
        }
    }
}

dependencies {
    implementation 'io.github.langnix:resource-security-wrapper:0.2.0' // x-release-please-version
}
```

## Releases und Versionierung

Die Versionen folgen [Semantic Versioning](https://semver.org/lang/de/) und werden mit
[release-please](https://github.com/googleapis/release-please) aus den Commit-Messages auf
`main` abgeleitet. Commit-Messages folgen deshalb [Conventional Commits](https://www.conventionalcommits.org/de/):

| Commit-Message | Wirkung |
|---|---|
| `fix: …` | Patch (`1.2.3` → `1.2.4`) |
| `feat: …` | Minor (`1.2.3` → `1.3.0`) |
| `feat!: …` oder Footer `BREAKING CHANGE: …` | Major (`1.2.3` → `2.0.0`) |
| `perf: …`, `deps: …` | Patch |
| `docs:`, `refactor:`, `test:`, `build:`, `ci:`, `chore:` | kein Release |

Ein Scope ist optional, z. B. `fix(claims): …`. Solange die Version `0.x` ist, erhöht ein
Breaking Change nur die Minor-Version (`0.3.0` → `0.4.0`). Version `1.0.0` wird bewusst
ausgelöst, mit einem Commit, der den Footer `Release-As: 1.0.0` trägt.

PRs werden per Squash gemergt, dadurch wird der **PR-Titel** zur Commit-Message. Der
Workflow `PR-Titel` prüft, dass er dem Format entspricht.

Ablauf:

1. Nach jedem Merge auf `main` pflegt release-please einen Release-PR mit der nächsten
   Version, aktualisiertem `version.txt` und `CHANGELOG.md`.
2. Wird der Release-PR gemergt, entstehen Git-Tag (`vX.Y.Z`) und GitHub Release mit
   Changelog. Danach wird die Lib gebaut, nach GitHub Packages veröffentlicht und die
   JARs werden an das Release gehängt.

happy usage
