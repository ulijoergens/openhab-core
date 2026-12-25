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
package org.openhab.core.io.http.auth;

import java.net.URI;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.auth.AuthenticationException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * A service that signs users in outside of openHAB, for example at an OpenID Connect provider. The login page shows a
 * button for every registered service, next to the form for the user name and password.
 * <p>
 * When the user comes back, the provider is responsible for verifying who the user is and for making sure that the
 * response belongs to the browser that started the login. It then calls the {@link AuthorizationCompleter}.
 * <p>
 * Methods can be called by several threads at the same time.
 *
 * @author Uli Joergens - Initial contribution
 */
@NonNullByDefault
public interface ExternalLoginProvider {

    /**
     * Gets the identifier of this provider, which has to be unique among all providers and must not change while the
     * service is registered.
     *
     * @return the identifier
     */
    String getId();

    /**
     * Gets the name that the button on the login page shows to the user.
     *
     * @return the name as plain text
     */
    String getDisplayName();

    /**
     * Starts a login after the user has chosen this provider.
     * <p>
     * The provider can add cookies to the response, but must not write its body or set its status, because the login
     * page sends the browser on to the returned address.
     *
     * @param loginRequest the request to hand to the {@link AuthorizationCompleter} once the user has signed in. It has
     *            to be used once at most, and discarded if the user does not sign in within a reasonable time.
     * @param request the HTTP request of the login page
     * @param response the HTTP response of the login page
     * @return the absolute http or https address where the user signs in
     * @throws AuthenticationException if the login cannot be started, for example because the provider is unreachable
     */
    URI startLogin(ExternalLoginRequest loginRequest, HttpServletRequest request, HttpServletResponse response)
            throws AuthenticationException;
}
