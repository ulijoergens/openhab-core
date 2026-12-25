/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.core.io.http.auth.internal;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.openhab.core.auth.Authentication;
import org.openhab.core.auth.AuthenticationException;
import org.openhab.core.auth.AuthenticationProvider;
import org.openhab.core.auth.ManagedUser;
import org.openhab.core.auth.PendingToken;
import org.openhab.core.auth.Role;
import org.openhab.core.auth.User;
import org.openhab.core.auth.UserRegistry;
import org.openhab.core.i18n.LocaleProvider;
import org.openhab.core.io.http.auth.ExternalLoginProvider;
import org.openhab.core.io.http.auth.ExternalLoginRequest;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Tests the login through an {@link ExternalLoginProvider}, from the button on the login page to the authorization
 * code.
 *
 * @author Uli Joergens - Initial contribution
 */
@NonNullByDefault
public class ExternalLoginTest {

    private static final String ORIGIN = "https://openhab.local:8443";
    private static final String EXTERNAL_SITE = "https://claude.ai/callback";
    private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /** Stands in for an add-on, and keeps the login request as an add-on would while the user signs in. */
    private static class TestProvider implements ExternalLoginProvider {
        private final String id;
        private final String displayName;
        URI loginUri = URI.create("https://kc.example.org/auth?client_id=openhab&state=abc");
        @Nullable
        Exception failure;
        @Nullable
        ExternalLoginRequest loginRequest;

        TestProvider(String id, String displayName) {
            this.id = id;
            this.displayName = displayName;
        }

        @Override
        public String getId() {
            return id;
        }

        @Override
        public String getDisplayName() {
            return displayName;
        }

        @Override
        public URI startLogin(ExternalLoginRequest loginRequest, HttpServletRequest request,
                HttpServletResponse response) throws AuthenticationException {
            if (failure instanceof AuthenticationException e) {
                throw e;
            } else if (failure instanceof RuntimeException e) {
                throw e;
            }
            this.loginRequest = loginRequest;
            return loginUri;
        }
    }

    private final UserRegistry userRegistry = mock(UserRegistry.class);
    private final AuthenticationProvider authProvider = mock(AuthenticationProvider.class);
    private final HttpServletResponse resp = mock(HttpServletResponse.class);
    private final StringWriter body = new StringWriter();
    private final TestProvider provider = new TestProvider("oidc", "Keycloak");
    private final ManagedUser bob = new ManagedUser("bob", "salt", "hash");

    private @NonNullByDefault({}) AuthorizePageServlet servlet;
    private @NonNullByDefault({}) AuthorizationCompleterImpl completer;

    @BeforeEach
    public void setUp() throws Exception {
        BundleContext bundleContext = mock(BundleContext.class);
        when(bundleContext.getBundle()).thenReturn(mock(Bundle.class));
        LocaleProvider localeProvider = mock(LocaleProvider.class);
        when(localeProvider.getLocale()).thenReturn(Locale.ENGLISH);
        when(resp.getWriter()).thenReturn(new PrintWriter(body));
        bob.setRoles(Set.of(Role.USER));
        when(userRegistry.get("bob")).thenReturn(bob);

        servlet = new AuthorizePageServlet(bundleContext, userRegistry, authProvider, localeProvider, null);
        servlet.pageTemplate = Files.readString(Path.of("pages/authorize.html"), StandardCharsets.UTF_8);
        servlet.csrfTokens.put("csrf", Instant.now());
        servlet.addExternalLoginProvider(provider);
        completer = new AuthorizationCompleterImpl(userRegistry);
    }

    private static HttpServletRequest request(String redirectUri, Map<String, String> additionalParams) {
        Map<String, String[]> params = new HashMap<>();
        params.put("redirect_uri", new String[] { redirectUri });
        params.put("client_id", new String[] { redirectUri });
        params.put("response_type", new String[] { "code" });
        params.put("scope", new String[] { "admin" });
        params.put("code_challenge", new String[] { CHALLENGE });
        params.put("code_challenge_method", new String[] { "S256" });
        params.put("state", new String[] { "ui-state" });
        additionalParams.forEach((name, value) -> params.put(name, new String[] { value }));
        HttpServletRequest req = mock(HttpServletRequest.class);
        when(req.getScheme()).thenReturn("https");
        when(req.getServerName()).thenReturn("openhab.local");
        when(req.getServerPort()).thenReturn(8443);
        when(req.getRemoteAddr()).thenReturn("192.0.2.1");
        when(req.getParameterMap()).thenReturn(params);
        return req;
    }

    /** The form as the browser submits it when a provider's button is clicked. */
    private static HttpServletRequest buttonClick(String providerId) {
        return request(ORIGIN,
                Map.of("csrf_token", "csrf", "username", "", "password", "", "external_login", providerId));
    }

    private ExternalLoginRequest startedLogin() {
        ExternalLoginRequest loginRequest = provider.loginRequest;
        assertNotNull(loginRequest);
        return loginRequest;
    }

    @Test
    public void loginPageHasAButtonForEachProvider() throws Exception {
        servlet.addExternalLoginProvider(new TestProvider("other", "<b>{message}</b>"));

        servlet.doGet(request(ORIGIN, Map.of()), resp);

        String page = body.toString();
        assertTrue(page.contains("name=\"external_login\" value=\"oidc\" formnovalidate>Sign in with Keycloak<"));
        assertTrue(page.contains("Sign in with &lt;b&gt;&#123;message&#125;&lt;/b&gt;<"));
        // the Enter key uses the first button of a form, which has to stay the login with the password
        assertTrue(page.indexOf("type=\"Submit\"") < page.indexOf("external_login"));
    }

    @Test
    public void loginPageIsUnchangedWithoutProvider() throws Exception {
        servlet.removeExternalLoginProvider(provider);

        servlet.doGet(request(ORIGIN, Map.of()), resp);

        assertFalse(body.toString().contains("external_login"));
        assertFalse(body.toString().contains("{externalLogins}"));
    }

    @Test
    public void externalLoginEndsWithACodeForTheOriginalRequest() throws Exception {
        servlet.doPost(buttonClick("oidc"), resp);

        // a redirect would be blocked by the form-action policy of the login page
        verify(resp, never()).addHeader(eq("Location"), any());
        assertTrue(body.toString().contains(
                "http-equiv=\"refresh\" content=\"0;url=https://kc.example.org/auth?client_id=openhab&amp;state=abc\""));
        verify(authProvider, never()).authenticate(any());
        assertFalse(servlet.csrfTokens.containsKey("csrf"));

        HttpServletResponse callbackResponse = mock(HttpServletResponse.class);
        completer.complete(startedLogin(), bob, callbackResponse);

        PendingToken token = bob.getPendingToken();
        assertNotNull(token);
        assertEquals(ORIGIN, token.getClientId());
        assertEquals(ORIGIN, token.getRedirectUri());
        assertEquals("admin", token.getScope());
        assertEquals(CHALLENGE, token.getCodeChallenge());
        assertEquals("S256", token.getCodeChallengeMethod());
        verify(userRegistry).update(bob);
        ArgumentCaptor<String> location = ArgumentCaptor.forClass(String.class);
        verify(callbackResponse).addHeader(eq("Location"), location.capture());
        verify(callbackResponse).setStatus(302);
        assertEquals(ORIGIN + "?code=" + token.getAuthorizationCode() + "&state=ui-state", location.getValue());
    }

    @Test
    public void externalLoginNeedsACsrfToken() throws Exception {
        servlet.csrfTokens.clear();

        servlet.doPost(buttonClick("oidc"), resp);

        assertNull(provider.loginRequest);
        assertTrue(body.toString().contains("Please try again."));
    }

    @Test
    public void externalSiteStillHasToBeConfirmed() throws Exception {
        servlet.doPost(request(EXTERNAL_SITE,
                Map.of("csrf_token", "csrf", "external_login", "oidc", "confirm_host", "claude-ai.com")), resp);
        assertNull(provider.loginRequest);

        servlet.csrfTokens.put("csrf", Instant.now());
        servlet.doPost(request(EXTERNAL_SITE,
                Map.of("csrf_token", "csrf", "external_login", "oidc", "confirm_host", "claude.ai")), resp);
        assertNotNull(provider.loginRequest);
    }

    @Test
    public void noExternalLoginBeforeTheFirstAccountExists() throws Exception {
        when(userRegistry.isFirstUserSignupAllowed()).thenReturn(true);

        servlet.doGet(request(ORIGIN, Map.of()), resp);
        assertFalse(body.toString().contains("external_login"));

        servlet.doPost(request(ORIGIN, Map.of("csrf_token", "csrf", "external_login", "oidc")), resp);
        assertNull(provider.loginRequest);
        verify(userRegistry, never()).register(any(), any(), any());
    }

    /** A provider that is down must not cause the waiting time that failed logins with a password cause. */
    @Test
    public void failedStartKeepsThePasswordLoginUsable() throws Exception {
        provider.failure = new AuthenticationException("unreachable");
        servlet.doPost(buttonClick("oidc"), resp);
        assertTrue(body.toString().contains("could not be started"));
        assertTrue(body.toString().contains("name=\"password\""));

        servlet.csrfTokens.put("csrf", Instant.now());
        provider.failure = new IllegalArgumentException("defect");
        servlet.doPost(buttonClick("oidc"), resp);
        verify(resp, never()).addHeader(eq("Location"), any());

        servlet.csrfTokens.put("csrf", Instant.now());
        servlet.doPost(buttonClick("removed"), resp);

        servlet.csrfTokens.put("csrf", Instant.now());
        when(authProvider.authenticate(any())).thenReturn(new Authentication("bob", Role.USER));
        servlet.doPost(request(ORIGIN, Map.of("csrf_token", "csrf", "username", "bob", "password", "secret")), resp);
        verify(resp).addHeader(eq("Location"), startsWith(ORIGIN + "?code="));
    }

    @ParameterizedTest
    @ValueSource(strings = { "javascript:alert(1)", "/relative", "ftp://kc.example.org" })
    public void unusableLoginAddressIsRefused(String loginUri) throws Exception {
        provider.loginUri = URI.create(loginUri);

        servlet.doPost(buttonClick("oidc"), resp);

        assertTrue(body.toString().contains("could not be started"));
        assertFalse(body.toString().contains(loginUri + "\""));
    }

    @Test
    public void unknownUserGetsNoCode() throws Exception {
        servlet.doPost(buttonClick("oidc"), resp);
        ExternalLoginRequest loginRequest = startedLogin();
        User unknown = new ManagedUser("eve", "salt", "hash");
        HttpServletResponse callbackResponse = mock(HttpServletResponse.class);

        assertThrows(AuthenticationException.class, () -> completer.complete(loginRequest, unknown, callbackResponse));

        verifyNoInteractions(callbackResponse);
    }

    @Test
    public void foreignLoginRequestIsRefused() {
        ExternalLoginRequest foreign = new ExternalLoginRequest() {
        };
        assertThrows(IllegalArgumentException.class, () -> completer.complete(foreign, bob, resp));
        verify(userRegistry, never()).update(any());
    }
}
