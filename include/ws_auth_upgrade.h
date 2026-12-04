/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef APACHE_WS_AUTH_UPGRADE_H
#define APACHE_WS_AUTH_UPGRADE_H

#include "httpd.h"
#include "ws_auth_context.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Capture the pre-upgrade authentication context, perform the upgrade-point
 * revalidation, compare the explicit before/after principal and permission
 * sets, and return the handoff that must be passed into the upgraded tunnel.
 *
 * @param r Current upgrade request.
 * @param enabled Whether the administrator enabled context inheritance.
 * @param recheck Whether to rerun/revalidate authentication and authorization.
 * @param handoff Returned handoff; NULL when @a enabled is false.
 * @return OK, or an HTTP error status that must abort the upgrade.
 */
AP_DECLARE(int) ap_ws_auth_upgrade_check(request_rec *r, int enabled,
                                        int recheck,
                                        ap_ws_auth_handoff_t **handoff);

#ifdef __cplusplus
}
#endif

#endif /* APACHE_WS_AUTH_UPGRADE_H */
