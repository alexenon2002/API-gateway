
package ru.shim.api_gateway.config;

import org.jspecify.annotations.NonNull;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.oauth2.core.user.OAuth2UserAuthority;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Configuration
public class SecurityConfig {

    private static Stream<Map<String, Object>> claimsFrom(
            GrantedAuthority authority) {

        return authority instanceof OidcUserAuthority oidc
                ? Stream.concat(
                Stream.of(oidc.getIdToken().getClaims()),
                Optional.ofNullable(oidc.getUserInfo()).stream().map(OidcUserInfo::getClaims))
                : authority instanceof OAuth2UserAuthority oauth2
                ? Stream.of(oauth2.getAttributes())
                : Stream.empty();
    }

    private static Stream<GrantedAuthority> extractRealmRoles(
            @NonNull Map<String, Object> claims) {

        return Optional.ofNullable(claims.get("realm_access"))
                .filter(Map.class::isInstance)
                .map(value -> (Map<?, ?>) value)
                .map(realm -> realm.get("roles"))
                .filter(Collection.class::isInstance)
                .map(value -> (Collection<?>) value)
                .stream()
                .flatMap(Collection::stream)
                .filter(String.class::isInstance)
                .map(String.class::cast)
                .map(role ->
                        (GrantedAuthority) new SimpleGrantedAuthority(
                                "ROLE_" + role));
    }

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            JwtAuthenticationConverter jwtAuthenticationConverter,
            GrantedAuthoritiesMapper oidcAuthoritiesMapper
    ) throws Exception {
        http
                .csrf(csrf -> csrf
                        .ignoringRequestMatchers(
                                "/api/files",
                                "/api/files/**"))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(
                                "/api/files",
                                "/api/files/**"
                        ).hasAnyRole("USER", "ADMIN")
                        .anyRequest().authenticated())
                .oauth2Login(oauth2 -> oauth2
                        .userInfoEndpoint(userInfo -> userInfo
                                .userAuthoritiesMapper(oidcAuthoritiesMapper)))
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt
                                .jwtAuthenticationConverter(
                                        jwtAuthenticationConverter)));
        return http.build();
    }

    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {

        var converter = new JwtAuthenticationConverter();
        var scopesConverter = new JwtGrantedAuthoritiesConverter();
        converter.setPrincipalClaimName("preferred_username");
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            var authorities = new LinkedHashSet<GrantedAuthority>(
                    Optional.of(scopesConverter.convert(jwt))
                            .orElseGet(List::of));
            extractRealmRoles(jwt.getClaims())
                    .forEach(authorities::add);
            return authorities;
        });
        return converter;
    }

    @Bean
    public GrantedAuthoritiesMapper oidcAuthoritiesMapper() {

        return authorities -> authorities.stream()
                .flatMap(authority -> Stream.concat(
                        Stream.of(authority),
                        claimsFrom(authority)
                                .flatMap(SecurityConfig::extractRealmRoles)
                ))
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }
}
