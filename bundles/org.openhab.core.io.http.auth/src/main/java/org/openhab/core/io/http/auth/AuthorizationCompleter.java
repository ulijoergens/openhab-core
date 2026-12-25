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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.auth.AuthenticationException;
import org.openhab.core.auth.User;

import jakarta.servlet.http.HttpServletResponse;

/**
 * Finishes a login that was started by an {@link ExternalLoginProvider}.
 *
 * @author Uli Joergens - Initial contribution
 */
@NonNullByDefault
public interface AuthorizationCompleter {

    /**
     * Issues an openHAB authorization code for the user and redirects the browser to the client that asked for it, as
     * the login page does after a login with a password. The caller must not write to the response afterwards.
     * <p>
     * The caller vouches for the user: no further check of the user's identity takes place.
     *
     * @param loginRequest the request that was passed to
     *            {@link ExternalLoginProvider#startLogin(ExternalLoginRequest, jakarta.servlet.http.HttpServletRequest, HttpServletResponse)}
     * @param user the user who has signed in, who has to exist in the {@link org.openhab.core.auth.UserRegistry}
     * @param response the HTTP response to send the redirect with
     * @throws AuthenticationException if the user does not exist or cannot hold sessions. The response is unchanged in
     *             this case.
     * @throws IllegalArgumentException if the request was not created by the login page
     */
    void complete(ExternalLoginRequest loginRequest, User user, HttpServletResponse response)
            throws AuthenticationException;
}
