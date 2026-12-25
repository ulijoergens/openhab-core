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

/**
 * The authorization request that a client, such as the Main UI, sent to the login page, and that waits for the user to
 * sign in through an {@link ExternalLoginProvider}.
 * <p>
 * Instances are only created by the login page, after it has validated the request. A provider keeps the instance while
 * the user signs in, and hands it back unchanged to the {@link AuthorizationCompleter}.
 *
 * @author Uli Joergens - Initial contribution
 */
@NonNullByDefault
public interface ExternalLoginRequest {
}
