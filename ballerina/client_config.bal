// Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
//
// WSO2 LLC. licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

import ballerina/log;

# Logs a warning when TLS settings turn off a security check: certificate validation (`enable = false`) or host name
# verification (`verifyHostName = false`). A connector calls it in its own `init` with its name, after its clients are
# created: once for the connection's `secureSocket`, and once for the `secureSocket` of its `credentialProviderConfig`
# when that is set and passed to `auth:CredentialProvider`, which does not call it itself. It is logged with `ballerina/log`, so the log configuration of the program applies
# (for example, a `ballerina.log` level of `ERROR` hides it). The client name is logged as the `client` key, so the
# warnings of different clients in one program can be told apart. A client name that starts with `aws.` is also
# logged as the module (`ballerinax/aws.s3` for `aws.s3`), so a per-module level in `Config.toml` hides the warning
# of that connector only:
# ```toml
# [[ballerina.log.modules]]
# name = "ballerinax/aws.s3"
# level = "ERROR"
# ```
# Other names are logged under `ballerinax/aws`.
# ```ballerina
# aws:logInsecureClientConfig(config?.secureSocket, "aws.s3");
# ```
#
# + secureSocket - The TLS settings of the client, or `()` when none are set
# + clientName - The client the settings belong to, such as `aws.s3`
public isolated function logInsecureClientConfig(ClientSecureSocket? secureSocket,
        string clientName = "auth:CredentialProvider") {
    if secureSocket is () {
        return;
    }
    // `ballerina/log` takes the module of a log line, and so its per-module level, from the caller of `printWarn`,
    // which is this package. Pass the connector's module instead, so that its level applies
    string moduleName = clientName.startsWith("aws.") ? "ballerinax/" + clientName : "ballerinax/aws";
    if !secureSocket.enable {
        log:printWarn("TLS certificate validation is disabled (secureSocket.enable = false): every server " +
            "certificate is trusted and host names are not verified. Do not use this in production",
            'client = clientName, 'module = moduleName);
    } else if !secureSocket.verifyHostName {
        log:printWarn("Host name verification is disabled (secureSocket.verifyHostName = false): the server " +
            "certificate is still validated, but a certificate issued for another host is accepted",
            'client = clientName, 'module = moduleName);
    }
}
