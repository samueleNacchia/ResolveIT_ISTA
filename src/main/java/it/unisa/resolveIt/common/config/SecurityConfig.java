package it.unisa.resolveIt.common.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

import java.util.Set;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                   SecurityContextRepository securityContextRepository) throws Exception {
        http
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                .authorizeHttpRequests(auth -> auth
                        // pagine pubbliche
                        .requestMatchers("/error").permitAll()
                        .requestMatchers("/login-form", "/register").anonymous()
                        .requestMatchers("/registrazione-in-attesa", "/register/pending").permitAll()
                        .requestMatchers("/register/confirm").permitAll()
                        .requestMatchers(HttpMethod.POST, "/register/resend").permitAll()

                        // GET /gestore e POST di gestione account/categorie: solo GESTORE
                        .requestMatchers(HttpMethod.GET, "/gestore").hasAuthority("GESTORE")
                        .requestMatchers(HttpMethod.POST,
                                "/registerOperator",
                                "/account/removeCliente",
                                "/account/removeOperatore",
                                "/categoria/disableCategoria",
                                "/categoria/enableCategoria",
                                "/categoria/addCategoria",
                                "/categoria/updateCategoria"
                        ).hasAuthority("GESTORE")
                        .requestMatchers("/ticket/home", "/ticket/salva/**", "/ticket/elimina/**").hasAuthority("CLIENTE")
                        .requestMatchers("/ticket/operatore-home", "/ticket/prendi/**", "/ticket/risolvi/**", "/ticket/rilascia/**").hasAuthority("OPERATORE")
                        .requestMatchers("/my-profile", "/ticket/download/**").hasAnyAuthority("CLIENTE", "OPERATORE")
                )
                .formLogin(form -> form
                        .loginPage("/login-form")
                        .loginProcessingUrl("/login")
                        .successHandler((request, response, authentication) -> {
                            Set<String> roles = AuthorityUtils.authorityListToSet(authentication.getAuthorities());

                            // Reindirizzamento basato sui ruoli
                            if (roles.contains("GESTORE")) {
                                response.sendRedirect("/gestore");
                            } else if (roles.contains("OPERATORE")) {
                                response.sendRedirect("/ticket/operatore-home");
                            } else if (roles.contains("CLIENTE")) {
                                response.sendRedirect("/ticket/home");
                            } else {
                                response.sendRedirect(request.getContextPath() + "/");
                            }
                        })
                        .failureHandler((request, response, exception) -> {
                            if (exception instanceof DisabledException) {
                                String email = request.getParameter("username");
                                response.sendRedirect("/login-form?unverified=true&email="
                                        + URLEncoder.encode(email == null ? "" : email, StandardCharsets.UTF_8));
                            } else {
                                response.sendRedirect("/login-form?error=true");
                            }
                        })
                )
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login-form??logout=true")
                        .invalidateHttpSession(true)
                        .deleteCookies("JSESSIONID")
                        .permitAll()
                )
                .exceptionHandling(exception -> exception
                        .accessDeniedHandler((request, response, accessDeniedException) -> {
                            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
                            if (auth != null) {
                                Set<String> roles = AuthorityUtils.authorityListToSet(auth.getAuthorities());
                                if (roles.contains("GESTORE")) {
                                    response.sendRedirect("/gestore");
                                } else if (roles.contains("OPERATORE")) {
                                    response.sendRedirect("/ticket/operatore-home");
                                } else {
                                    response.sendRedirect("/ticket/home");
                                }
                            } else {
                                response.sendRedirect("/login-form");
                            }
                        })
                );

        return http.build();
    }


    @Bean
    public WebSecurityCustomizer webSecurityCustomizer() {
        return (web) -> web.ignoring()
                .requestMatchers("/css/**", "/js/**", "/images/**", "/favicon.ico");
    }
}