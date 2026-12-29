//! Generated service traits from CSIL specification

use super::types::*;

#[derive(Debug, Clone)]
pub struct ServiceError {
    pub code: i32,
    pub message: String,
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "service error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for ServiceError {}

/// Ops service trait
pub trait Ops {
    type Context;
    /// healthcheck (request/response).
    fn healthcheck(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<CheckResult, ServiceError>;
    /// readiness (request/response).
    fn readiness(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<CheckResult, ServiceError>;
}

/// Hello service trait
pub trait Hello {
    type Context;
    /// hello (request/response).
    fn hello(
        &self,
        ctx: &Self::Context,
        input: HelloRequest,
    ) -> Result<HelloResponse, ServiceError>;
}

/// Guestbook service trait
pub trait Guestbook {
    type Context;
    /// create-entry (request/response).
    fn create_entry(
        &self,
        ctx: &Self::Context,
        input: CreateGuestbookRequest,
    ) -> Result<GuestbookEntry, ServiceError>;
    /// list-entries (request/response).
    fn list_entries(
        &self,
        ctx: &Self::Context,
        input: GuestbookListRequest,
    ) -> Result<GuestbookListResponse, ServiceError>;
    /// update-entry (request/response).
    fn update_entry(
        &self,
        ctx: &Self::Context,
        input: UpdateGuestbookRequest,
    ) -> Result<GuestbookEntry, ServiceError>;
    /// delete-entry (request/response).
    fn delete_entry(
        &self,
        ctx: &Self::Context,
        input: DeleteGuestbookRequest,
    ) -> Result<DeleteGuestbookResponse, ServiceError>;
}

/// DomainKeys service trait
pub trait DomainKeys {
    type Context;
    /// get-domain-keys (request/response).
    fn get_domain_keys(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<GetDomainKeysResponse, ServiceError>;
    /// get-revocations (request/response).
    fn get_revocations(
        &self,
        ctx: &Self::Context,
        input: GetRevocationsRequest,
    ) -> Result<GetRevocationsResponse, ServiceError>;
}

/// UserKeys service trait
pub trait UserKeys {
    type Context;
    /// get-user-keys (request/response).
    fn get_user_keys(
        &self,
        ctx: &Self::Context,
        input: GetUserKeysRequest,
    ) -> Result<GetUserKeysResponse, ServiceError>;
}

/// ApplicationKeys service trait
pub trait ApplicationKeys {
    type Context;
    /// get-application-keys (request/response).
    fn get_application_keys(
        &self,
        ctx: &Self::Context,
        input: GetApplicationKeysRequest,
    ) -> Result<GetApplicationKeysResponse, ServiceError>;
    /// start-key-challenge (request/response).
    fn start_key_challenge(
        &self,
        ctx: &Self::Context,
        input: StartApplicationKeyChallengeRequest,
    ) -> Result<StartApplicationKeyChallengeResponse, ServiceError>;
    /// add-key (request/response).
    fn add_key(
        &self,
        ctx: &Self::Context,
        input: AddApplicationKeyRequest,
    ) -> Result<AddApplicationKeyResponse, ServiceError>;
    /// renew-attestation (request/response).
    fn renew_attestation(
        &self,
        ctx: &Self::Context,
        input: RenewApplicationKeyAttestationRequest,
    ) -> Result<RenewApplicationKeyAttestationResponse, ServiceError>;
    /// revoke-key (request/response).
    fn revoke_key(
        &self,
        ctx: &Self::Context,
        input: RevokeApplicationKeyRequest,
    ) -> Result<RevokeApplicationKeyResponse, ServiceError>;
}

/// Identity service trait
pub trait Identity {
    type Context;
    /// get-user-info (request/response).
    fn get_user_info(
        &self,
        ctx: &Self::Context,
        input: SignedUserInfoRequest,
    ) -> Result<UserInfo, ServiceError>;
}

/// Handshake service trait
pub trait Handshake {
    type Context;
    /// handshake (request/response).
    fn handshake(
        &self,
        ctx: &Self::Context,
        input: HandshakeRequest,
    ) -> Result<HandshakeResponse, ServiceError>;
    /// bind (request/response).
    fn bind(
        &self,
        ctx: &Self::Context,
        input: ChannelBindRequest,
    ) -> Result<ChannelBindResponse, ServiceError>;
}

/// I18n service trait
pub trait I18n {
    type Context;
    /// get-translations (request/response).
    fn get_translations(
        &self,
        ctx: &Self::Context,
        input: TranslationsRequest,
    ) -> Result<TranslationsResponse, ServiceError>;
    /// list-locales (request/response).
    fn list_locales(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListLocalesResponse, ServiceError>;
}

/// Ui service trait
pub trait Ui {
    type Context;
    /// get-configuration (request/response).
    fn get_configuration(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<GetUiConfigurationResponse, ServiceError>;
}

/// Notification service trait
pub trait Notification {
    type Context;
    /// get-capabilities (request/response).
    fn get_capabilities(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<GetNotificationCapabilitiesResponse, ServiceError>;
}

/// Session service trait
pub trait Session {
    type Context;
    /// signup (request/response).
    fn signup(
        &self,
        ctx: &Self::Context,
        input: SignupRequest,
    ) -> Result<EmptyRequest, ServiceError>;
    /// login-password (request/response).
    fn login_password(
        &self,
        ctx: &Self::Context,
        input: SessionPasswordLoginRequest,
    ) -> Result<SessionPasswordLoginResponse, ServiceError>;
    /// get-current (request/response).
    fn get_current(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<SessionCurrentResponse, ServiceError>;
    /// logout (request/response).
    fn logout(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<SessionLogoutResponse, ServiceError>;
    /// introspect (request/response).
    fn introspect(
        &self,
        ctx: &Self::Context,
        input: IntrospectBrowserSessionRequest,
    ) -> Result<IntrospectBrowserSessionResponse, ServiceError>;
}

/// Recovery service trait
pub trait Recovery {
    type Context;
    /// request-password-recovery (request/response).
    fn request_password_recovery(
        &self,
        ctx: &Self::Context,
        input: RequestPasswordRecoveryRequest,
    ) -> Result<RequestPasswordRecoveryResponse, ServiceError>;
    /// validate-password-recovery (request/response).
    fn validate_password_recovery(
        &self,
        ctx: &Self::Context,
        input: ValidatePasswordRecoveryRequest,
    ) -> Result<ValidatePasswordRecoveryResponse, ServiceError>;
    /// complete-password-recovery (request/response).
    fn complete_password_recovery(
        &self,
        ctx: &Self::Context,
        input: CompletePasswordRecoveryRequest,
    ) -> Result<CompletePasswordRecoveryResponse, ServiceError>;
}

/// BrowserAuthorization service trait
pub trait BrowserAuthorization {
    type Context;
    /// inspect (request/response).
    fn inspect(
        &self,
        ctx: &Self::Context,
        input: BrowserAuthorizationInspectRequest,
    ) -> Result<BrowserAuthorizationInspectResponse, ServiceError>;
    /// complete (request/response).
    fn complete(
        &self,
        ctx: &Self::Context,
        input: BrowserAuthorizationCompleteRequest,
    ) -> Result<BrowserAuthorizationCompleteResponse, ServiceError>;
    /// inspect-act-as (request/response).
    fn inspect_act_as(
        &self,
        ctx: &Self::Context,
        input: BrowserActAsInspectRequest,
    ) -> Result<BrowserActAsInspectResponse, ServiceError>;
    /// complete-act-as (request/response).
    fn complete_act_as(
        &self,
        ctx: &Self::Context,
        input: BrowserActAsCompleteRequest,
    ) -> Result<BrowserActAsCompleteResponse, ServiceError>;
    /// inspect-local-rp (request/response).
    fn inspect_local_rp(
        &self,
        ctx: &Self::Context,
        input: BrowserLocalRpInspectRequest,
    ) -> Result<BrowserLocalRpInspectResponse, ServiceError>;
    /// complete-local-rp (request/response).
    fn complete_local_rp(
        &self,
        ctx: &Self::Context,
        input: BrowserLocalRpCompleteRequest,
    ) -> Result<BrowserLocalRpCompleteResponse, ServiceError>;
}

/// BrowserIssuer service trait
pub trait BrowserIssuer {
    type Context;
    /// inspect-signing-request (request/response).
    fn inspect_signing_request(
        &self,
        ctx: &Self::Context,
        input: InspectSigningRequestRequest,
    ) -> Result<InspectSigningRequestResponse, ServiceError>;
    /// issue-for-signing-request (request/response).
    fn issue_for_signing_request(
        &self,
        ctx: &Self::Context,
        input: IssueForSigningRequestRequest,
    ) -> Result<IssueForSigningRequestResponse, ServiceError>;
}

/// Admin service trait
pub trait Admin {
    type Context;
    /// list-users (request/response).
    fn list_users(
        &self,
        ctx: &Self::Context,
        input: ListUsersRequest,
    ) -> Result<ListUsersResponse, ServiceError>;
    /// get-user (request/response).
    fn get_user(
        &self,
        ctx: &Self::Context,
        input: GetUserRequest,
    ) -> Result<GetUserResponse, ServiceError>;
    /// get-user-authentication-activity (request/response).
    fn get_user_authentication_activity(
        &self,
        ctx: &Self::Context,
        input: GetUserAuthenticationActivityRequest,
    ) -> Result<GetUserAuthenticationActivityResponse, ServiceError>;
    /// create-user (request/response).
    fn create_user(
        &self,
        ctx: &Self::Context,
        input: CreateUserRequest,
    ) -> Result<CreateUserResponse, ServiceError>;
    /// create-administrator (request/response).
    fn create_administrator(
        &self,
        ctx: &Self::Context,
        input: CreateUserRequest,
    ) -> Result<CreateUserResponse, ServiceError>;
    /// update-user (request/response).
    fn update_user(
        &self,
        ctx: &Self::Context,
        input: UpdateUserRequest,
    ) -> Result<UpdateUserResponse, ServiceError>;
    /// deactivate-user (request/response).
    fn deactivate_user(
        &self,
        ctx: &Self::Context,
        input: DeactivateUserRequest,
    ) -> Result<DeactivateUserResponse, ServiceError>;
    /// activate-user (request/response).
    fn activate_user(
        &self,
        ctx: &Self::Context,
        input: ActivateUserRequest,
    ) -> Result<ActivateUserResponse, ServiceError>;
    /// purge-user (request/response).
    fn purge_user(
        &self,
        ctx: &Self::Context,
        input: PurgeUserRequest,
    ) -> Result<PurgeUserResponse, ServiceError>;
    /// revoke-domain-key (request/response).
    fn revoke_domain_key(
        &self,
        ctx: &Self::Context,
        input: RevokeDomainKeyRequest,
    ) -> Result<RevokeDomainKeyResponse, ServiceError>;
    /// reset-password (request/response).
    fn reset_password(
        &self,
        ctx: &Self::Context,
        input: ResetPasswordRequest,
    ) -> Result<ResetPasswordResponse, ServiceError>;
    /// authenticate (request/response).
    fn authenticate(
        &self,
        ctx: &Self::Context,
        input: AuthenticateRequest,
    ) -> Result<AuthenticateResponse, ServiceError>;
    /// remove-credential (request/response).
    fn remove_credential(
        &self,
        ctx: &Self::Context,
        input: RemoveCredentialRequest,
    ) -> Result<RemoveCredentialResponse, ServiceError>;
    /// set-claim (request/response).
    fn set_claim(
        &self,
        ctx: &Self::Context,
        input: SetClaimRequest,
    ) -> Result<SetClaimResponse, ServiceError>;
    /// remove-claim (request/response).
    fn remove_claim(
        &self,
        ctx: &Self::Context,
        input: RemoveClaimRequest,
    ) -> Result<RemoveClaimResponse, ServiceError>;
    /// list-user-claims (request/response).
    fn list_user_claims(
        &self,
        ctx: &Self::Context,
        input: ListUserClaimsRequest,
    ) -> Result<ListUserClaimsResponse, ServiceError>;
    /// get-user-claims (request/response).
    fn get_user_claims(
        &self,
        ctx: &Self::Context,
        input: AdminUserClaimsRequest,
    ) -> Result<AdminUserClaimsResponse, ServiceError>;
    /// set-user-claim (request/response).
    fn set_user_claim(
        &self,
        ctx: &Self::Context,
        input: SetUserClaimRequest,
    ) -> Result<SetUserClaimResponse, ServiceError>;
    /// list-settable-policies (request/response).
    fn list_settable_policies(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListSettablePoliciesResponse, ServiceError>;
    /// list-claim-types (request/response).
    fn list_claim_types(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListClaimTypesResponse, ServiceError>;
    /// set-claim-type (request/response).
    fn set_claim_type(
        &self,
        ctx: &Self::Context,
        input: SetClaimTypeRequest,
    ) -> Result<SetClaimTypeResponse, ServiceError>;
    /// remove-claim-type (request/response).
    fn remove_claim_type(
        &self,
        ctx: &Self::Context,
        input: RemoveClaimTypeRequest,
    ) -> Result<RemoveClaimTypeResponse, ServiceError>;
    /// list-claim-type-labels (request/response).
    fn list_claim_type_labels(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListClaimTypeLabelsResponse, ServiceError>;
    /// set-claim-type-label (request/response).
    fn set_claim_type_label(
        &self,
        ctx: &Self::Context,
        input: SetClaimTypeLabelRequest,
    ) -> Result<SetClaimTypeLabelResponse, ServiceError>;
    /// remove-claim-type-label (request/response).
    fn remove_claim_type_label(
        &self,
        ctx: &Self::Context,
        input: RemoveClaimTypeLabelRequest,
    ) -> Result<RemoveClaimTypeLabelResponse, ServiceError>;
    /// list-trusted-issuers (request/response).
    fn list_trusted_issuers(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListTrustedIssuersResponse, ServiceError>;
    /// add-trusted-issuer (request/response).
    fn add_trusted_issuer(
        &self,
        ctx: &Self::Context,
        input: AddTrustedIssuerRequest,
    ) -> Result<AddTrustedIssuerResponse, ServiceError>;
    /// remove-trusted-issuer (request/response).
    fn remove_trusted_issuer(
        &self,
        ctx: &Self::Context,
        input: RemoveTrustedIssuerRequest,
    ) -> Result<RemoveTrustedIssuerResponse, ServiceError>;
    /// list-release-rules (request/response).
    fn list_release_rules(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListReleaseRulesResponse, ServiceError>;
    /// set-release-rule (request/response).
    fn set_release_rule(
        &self,
        ctx: &Self::Context,
        input: SetReleaseRuleRequest,
    ) -> Result<SetReleaseRuleResponse, ServiceError>;
    /// remove-release-rule (request/response).
    fn remove_release_rule(
        &self,
        ctx: &Self::Context,
        input: RemoveReleaseRuleRequest,
    ) -> Result<RemoveReleaseRuleResponse, ServiceError>;
    /// list-pending-claim-approvals (request/response).
    fn list_pending_claim_approvals(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListPendingClaimApprovalsResponse, ServiceError>;
    /// approve-claim (request/response).
    fn approve_claim(
        &self,
        ctx: &Self::Context,
        input: ApproveClaimRequest,
    ) -> Result<ApproveClaimResponse, ServiceError>;
    /// reject-claim (request/response).
    fn reject_claim(
        &self,
        ctx: &Self::Context,
        input: RejectClaimRequest,
    ) -> Result<RejectClaimResponse, ServiceError>;
    /// admin-issue-attestation (request/response).
    fn admin_issue_attestation(
        &self,
        ctx: &Self::Context,
        input: AdminIssueAttestationRequest,
    ) -> Result<AdminIssueAttestationResponse, ServiceError>;
    /// preview-release-policy (request/response).
    fn preview_release_policy(
        &self,
        ctx: &Self::Context,
        input: PreviewReleasePolicyRequest,
    ) -> Result<PreviewReleasePolicyResponse, ServiceError>;
    /// preview-issuer-policy (request/response).
    fn preview_issuer_policy(
        &self,
        ctx: &Self::Context,
        input: PreviewIssuerPolicyRequest,
    ) -> Result<PreviewIssuerPolicyResponse, ServiceError>;
    /// grant-relation (request/response).
    fn grant_relation(
        &self,
        ctx: &Self::Context,
        input: GrantRelationRequest,
    ) -> Result<GrantRelationResponse, ServiceError>;
    /// remove-relation (request/response).
    fn remove_relation(
        &self,
        ctx: &Self::Context,
        input: RemoveRelationRequest,
    ) -> Result<RemoveRelationResponse, ServiceError>;
    /// list-relations (request/response).
    fn list_relations(
        &self,
        ctx: &Self::Context,
        input: ListRelationsRequest,
    ) -> Result<ListRelationsResponse, ServiceError>;
    /// check-permission (request/response).
    fn check_permission(
        &self,
        ctx: &Self::Context,
        input: CheckPermissionRequest,
    ) -> Result<CheckPermissionResponse, ServiceError>;
    /// recheck-pins (request/response).
    fn recheck_pins(
        &self,
        ctx: &Self::Context,
        input: RecheckPinsRequest,
    ) -> Result<RecheckPinsResponse, ServiceError>;
    /// list-local-rps (request/response).
    fn list_local_rps(
        &self,
        ctx: &Self::Context,
        input: ListLocalRpsRequest,
    ) -> Result<ListLocalRpsResponse, ServiceError>;
    /// get-local-rp (request/response).
    fn get_local_rp(
        &self,
        ctx: &Self::Context,
        input: GetLocalRpRequest,
    ) -> Result<GetLocalRpResponse, ServiceError>;
    /// approve-local-rp (request/response).
    fn approve_local_rp(
        &self,
        ctx: &Self::Context,
        input: ApproveLocalRpRequest,
    ) -> Result<ApproveLocalRpResponse, ServiceError>;
    /// deny-local-rp (request/response).
    fn deny_local_rp(
        &self,
        ctx: &Self::Context,
        input: DenyLocalRpRequest,
    ) -> Result<DenyLocalRpResponse, ServiceError>;
    /// revoke-local-rp (request/response).
    fn revoke_local_rp(
        &self,
        ctx: &Self::Context,
        input: RevokeLocalRpRequest,
    ) -> Result<RevokeLocalRpResponse, ServiceError>;
    /// get-local-rp-policy (request/response).
    fn get_local_rp_policy(
        &self,
        ctx: &Self::Context,
        input: GetLocalRpPolicyRequest,
    ) -> Result<GetLocalRpPolicyResponse, ServiceError>;
    /// set-local-rp-policy (request/response).
    fn set_local_rp_policy(
        &self,
        ctx: &Self::Context,
        input: SetLocalRpPolicyRequest,
    ) -> Result<SetLocalRpPolicyResponse, ServiceError>;
    /// purge-local-rp-tickets (request/response).
    fn purge_local_rp_tickets(
        &self,
        ctx: &Self::Context,
        input: PurgeLocalRpTicketsRequest,
    ) -> Result<PurgeLocalRpTicketsResponse, ServiceError>;
    /// get-sign-in-policy (request/response).
    fn get_sign_in_policy(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<SignInPolicy, ServiceError>;
    /// set-sign-in-policy (request/response).
    fn set_sign_in_policy(
        &self,
        ctx: &Self::Context,
        input: SetSignInPolicyRequest,
    ) -> Result<SignInPolicy, ServiceError>;
    /// set-user-password-lock (request/response).
    fn set_user_password_lock(
        &self,
        ctx: &Self::Context,
        input: SetUserPasswordLockRequest,
    ) -> Result<SetUserPasswordLockResponse, ServiceError>;
    /// list-app-access-policies (request/response).
    fn list_app_access_policies(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListAppAccessPoliciesResponse, ServiceError>;
    /// set-app-access-policy (request/response).
    fn set_app_access_policy(
        &self,
        ctx: &Self::Context,
        input: SetAppAccessPolicyRequest,
    ) -> Result<SetAppAccessPolicyResponse, ServiceError>;
    /// remove-app-access-policy (request/response).
    fn remove_app_access_policy(
        &self,
        ctx: &Self::Context,
        input: RemoveAppAccessPolicyRequest,
    ) -> Result<RemoveAppAccessPolicyResponse, ServiceError>;
    /// preview-app-access (request/response).
    fn preview_app_access(
        &self,
        ctx: &Self::Context,
        input: PreviewAppAccessRequest,
    ) -> Result<PreviewAppAccessResponse, ServiceError>;
    /// rename-user (request/response).
    fn rename_user(
        &self,
        ctx: &Self::Context,
        input: RenameUserRequest,
    ) -> Result<RenameUserResponse, ServiceError>;
    /// set-application-id (request/response).
    fn set_application_id(
        &self,
        ctx: &Self::Context,
        input: SetApplicationIdRequest,
    ) -> Result<SetApplicationIdResponse, ServiceError>;
    /// create-api-key (request/response).
    fn create_api_key(
        &self,
        ctx: &Self::Context,
        input: CreateApiKeyRequest,
    ) -> Result<CreateApiKeyResponse, ServiceError>;
    /// list-api-keys (request/response).
    fn list_api_keys(
        &self,
        ctx: &Self::Context,
        input: ListApiKeysRequest,
    ) -> Result<ListApiKeysResponse, ServiceError>;
    /// revoke-api-key (request/response).
    fn revoke_api_key(
        &self,
        ctx: &Self::Context,
        input: RevokeApiKeyRequest,
    ) -> Result<RevokeApiKeyResponse, ServiceError>;
    /// get-account-limits (request/response).
    fn get_account_limits(
        &self,
        ctx: &Self::Context,
        input: GetAccountLimitsRequest,
    ) -> Result<GetAccountLimitsResponse, ServiceError>;
    /// set-account-limits (request/response).
    fn set_account_limits(
        &self,
        ctx: &Self::Context,
        input: SetAccountLimitsRequest,
    ) -> Result<SetAccountLimitsResponse, ServiceError>;
    /// get-application-usage (request/response).
    fn get_application_usage(
        &self,
        ctx: &Self::Context,
        input: GetApplicationUsageRequest,
    ) -> Result<GetApplicationUsageResponse, ServiceError>;
    /// list-application-claim-types (request/response).
    fn list_application_claim_types(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListApplicationClaimTypesResponse, ServiceError>;
    /// set-application-claim-type (request/response).
    fn set_application_claim_type(
        &self,
        ctx: &Self::Context,
        input: SetApplicationClaimTypeRequest,
    ) -> Result<SetApplicationClaimTypeResponse, ServiceError>;
    /// remove-application-claim-type (request/response).
    fn remove_application_claim_type(
        &self,
        ctx: &Self::Context,
        input: RemoveApplicationClaimTypeRequest,
    ) -> Result<RemoveApplicationClaimTypeResponse, ServiceError>;
    /// list-application-claims (request/response).
    fn list_application_claims(
        &self,
        ctx: &Self::Context,
        input: ListApplicationClaimsRequest,
    ) -> Result<ListApplicationClaimsResponse, ServiceError>;
    /// set-application-claim (request/response).
    fn set_application_claim(
        &self,
        ctx: &Self::Context,
        input: SetApplicationClaimRequest,
    ) -> Result<SetApplicationClaimResponse, ServiceError>;
    /// remove-application-claim (request/response).
    fn remove_application_claim(
        &self,
        ctx: &Self::Context,
        input: RemoveApplicationClaimRequest,
    ) -> Result<RemoveApplicationClaimResponse, ServiceError>;
    /// list-user-devices (request/response).
    fn list_user_devices(
        &self,
        ctx: &Self::Context,
        input: ListUserDevicesRequest,
    ) -> Result<ListDevicesResponse, ServiceError>;
    /// revoke-user-device (request/response).
    fn revoke_user_device(
        &self,
        ctx: &Self::Context,
        input: RevokeUserDeviceRequest,
    ) -> Result<RevokeDeviceResponse, ServiceError>;
    /// list-user-saved-approvals (request/response).
    fn list_user_saved_approvals(
        &self,
        ctx: &Self::Context,
        input: ListUserSavedApprovalsRequest,
    ) -> Result<ListSavedApprovalsResponse, ServiceError>;
    /// revoke-user-saved-approval (request/response).
    fn revoke_user_saved_approval(
        &self,
        ctx: &Self::Context,
        input: RevokeUserSavedApprovalRequest,
    ) -> Result<RevokeSavedApprovalResponse, ServiceError>;
}

/// Account service trait
pub trait Account {
    type Context;
    /// change-password (request/response).
    fn change_password(
        &self,
        ctx: &Self::Context,
        input: ChangePasswordRequest,
    ) -> Result<ChangePasswordResponse, ServiceError>;
    /// get-my-info (request/response).
    fn get_my_info(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<GetMyInfoResponse, ServiceError>;
    /// list-settable-policies (request/response).
    fn list_settable_policies(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListSettablePoliciesResponse, ServiceError>;
    /// set-my-claim (request/response).
    fn set_my_claim(
        &self,
        ctx: &Self::Context,
        input: SetMyClaimRequest,
    ) -> Result<SetMyClaimResponse, ServiceError>;
    /// remove-my-claim (request/response).
    fn remove_my_claim(
        &self,
        ctx: &Self::Context,
        input: RemoveMyClaimRequest,
    ) -> Result<RemoveMyClaimResponse, ServiceError>;
    /// set-my-claim-sharing (request/response).
    fn set_my_claim_sharing(
        &self,
        ctx: &Self::Context,
        input: SetMyClaimSharingRequest,
    ) -> Result<SetMyClaimSharingResponse, ServiceError>;
    /// create-profile (request/response).
    fn create_profile(
        &self,
        ctx: &Self::Context,
        input: CreateProfileRequest,
    ) -> Result<CreateProfileResponse, ServiceError>;
    /// get-my-claim-settings (request/response).
    fn get_my_claim_settings(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<MyClaimSettingsResponse, ServiceError>;
    /// set-my-claim-keep-verified (request/response).
    fn set_my_claim_keep_verified(
        &self,
        ctx: &Self::Context,
        input: SetMyClaimKeepVerifiedRequest,
    ) -> Result<SetMyClaimKeepVerifiedResponse, ServiceError>;
    /// request-verification (request/response).
    fn request_verification(
        &self,
        ctx: &Self::Context,
        input: RequestVerificationRequest,
    ) -> Result<RequestVerificationResponse, ServiceError>;
    /// list-verified-contact-methods (request/response).
    fn list_verified_contact_methods(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListVerifiedContactMethodsResponse, ServiceError>;
    /// revoke-verified-contact-method (request/response).
    fn revoke_verified_contact_method(
        &self,
        ctx: &Self::Context,
        input: RevokeVerifiedContactMethodRequest,
    ) -> Result<RevokeVerifiedContactMethodResponse, ServiceError>;
    /// request-contact-verification (request/response).
    fn request_contact_verification(
        &self,
        ctx: &Self::Context,
        input: RequestContactVerificationRequest,
    ) -> Result<RequestContactVerificationResponse, ServiceError>;
    /// confirm-contact-verification (request/response).
    fn confirm_contact_verification(
        &self,
        ctx: &Self::Context,
        input: ConfirmContactVerificationRequest,
    ) -> Result<ConfirmContactVerificationResponse, ServiceError>;
    /// enroll-application-instance (request/response).
    fn enroll_application_instance(
        &self,
        ctx: &Self::Context,
        input: EnrollApplicationInstanceRequest,
    ) -> Result<EnrollApplicationInstanceResponse, ServiceError>;
    /// list-act-as-grants (request/response).
    fn list_act_as_grants(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListActAsGrantsResponse, ServiceError>;
    /// revoke-act-as-grant (request/response).
    fn revoke_act_as_grant(
        &self,
        ctx: &Self::Context,
        input: RevokeActAsGrantRequest,
    ) -> Result<RevokeActAsGrantResponse, ServiceError>;
    /// list-application-claim-types (request/response).
    fn list_application_claim_types(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListApplicationClaimTypesResponse, ServiceError>;
    /// list-my-application-claims (request/response).
    fn list_my_application_claims(
        &self,
        ctx: &Self::Context,
        input: ListMyApplicationClaimsRequest,
    ) -> Result<ListApplicationClaimsResponse, ServiceError>;
    /// set-my-application-claim (request/response).
    fn set_my_application_claim(
        &self,
        ctx: &Self::Context,
        input: SetMyApplicationClaimRequest,
    ) -> Result<SetApplicationClaimResponse, ServiceError>;
    /// remove-my-application-claim (request/response).
    fn remove_my_application_claim(
        &self,
        ctx: &Self::Context,
        input: RemoveMyApplicationClaimRequest,
    ) -> Result<RemoveApplicationClaimResponse, ServiceError>;
    /// create-device-enrollment-token (request/response).
    fn create_device_enrollment_token(
        &self,
        ctx: &Self::Context,
        input: CreateDeviceEnrollmentTokenRequest,
    ) -> Result<CreateDeviceEnrollmentTokenResponse, ServiceError>;
    /// list-devices (request/response).
    fn list_devices(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListDevicesResponse, ServiceError>;
    /// revoke-device (request/response).
    fn revoke_device(
        &self,
        ctx: &Self::Context,
        input: RevokeDeviceRequest,
    ) -> Result<RevokeDeviceResponse, ServiceError>;
    /// list-saved-approvals (request/response).
    fn list_saved_approvals(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<ListSavedApprovalsResponse, ServiceError>;
    /// revoke-saved-approval (request/response).
    fn revoke_saved_approval(
        &self,
        ctx: &Self::Context,
        input: RevokeSavedApprovalRequest,
    ) -> Result<RevokeSavedApprovalResponse, ServiceError>;
}

/// Attestation service trait
pub trait Attestation {
    type Context;
    /// deposit-claim (request/response).
    fn deposit_claim(
        &self,
        ctx: &Self::Context,
        input: DepositClaimRequest,
    ) -> Result<DepositClaimResponse, ServiceError>;
}

/// Rp service trait
pub trait Rp {
    type Context;
    #[allow(clippy::result_large_err)]
    /// sign-request (request/response).
    fn sign_request(
        &self,
        ctx: &Self::Context,
        input: RpSignRequest,
    ) -> Result<RpSignResponse, RpError>;
    #[allow(clippy::result_large_err)]
    /// decrypt-token (request/response).
    fn decrypt_token(
        &self,
        ctx: &Self::Context,
        input: RpDecryptRequest,
    ) -> Result<RpDecryptResponse, RpError>;
    #[allow(clippy::result_large_err)]
    /// verify-assertion (request/response).
    fn verify_assertion(
        &self,
        ctx: &Self::Context,
        input: RpVerifyRequest,
    ) -> Result<RpVerifyResponse, RpError>;
    #[allow(clippy::result_large_err)]
    /// userinfo-fetch (request/response).
    fn userinfo_fetch(
        &self,
        ctx: &Self::Context,
        input: RpUserInfoRequest,
    ) -> Result<UserInfo, RpError>;
    #[allow(clippy::result_large_err)]
    /// refresh-human (request/response).
    fn refresh_human(
        &self,
        ctx: &Self::Context,
        input: HumanRefreshTicket,
    ) -> Result<Claim, RpError>;
    /// issue-attestation (request/response).
    fn issue_attestation(
        &self,
        ctx: &Self::Context,
        input: RpIssueAttestationRequest,
    ) -> Result<RpIssueAttestationResponse, ServiceError>;
    /// resolve-domain-keys (request/response).
    fn resolve_domain_keys(
        &self,
        ctx: &Self::Context,
        input: RpResolveDomainKeysRequest,
    ) -> Result<RpResolveDomainKeysResponse, ServiceError>;
    /// resolve-application-keys (request/response).
    fn resolve_application_keys(
        &self,
        ctx: &Self::Context,
        input: RpResolveApplicationKeysRequest,
    ) -> Result<RpResolveApplicationKeysResponse, ServiceError>;
    /// act-as-refresh-grant (request/response).
    fn act_as_refresh_grant(
        &self,
        ctx: &Self::Context,
        input: RpActAsRefreshRequest,
    ) -> Result<RefreshActAsGrantResponse, ServiceError>;
    /// resolve-act-as-revocations (request/response).
    fn resolve_act_as_revocations(
        &self,
        ctx: &Self::Context,
        input: RpResolveActAsRevocationsRequest,
    ) -> Result<GetActAsGrantRevocationsResponse, ServiceError>;
    /// verify-claims (request/response).
    fn verify_claims(
        &self,
        ctx: &Self::Context,
        input: RpVerifyClaimsRequest,
    ) -> Result<RpVerifyClaimsResponse, ServiceError>;
    /// verify-application-claims (request/response).
    fn verify_application_claims(
        &self,
        ctx: &Self::Context,
        input: RpVerifyApplicationClaimsRequest,
    ) -> Result<RpVerifyClaimsResponse, ServiceError>;
}

/// ActAs service trait
pub trait ActAs {
    type Context;
    /// refresh-grant (request/response).
    fn refresh_grant(
        &self,
        ctx: &Self::Context,
        input: RefreshActAsGrantRequest,
    ) -> Result<RefreshActAsGrantResponse, ServiceError>;
    /// get-grant-revocations (request/response).
    fn get_grant_revocations(
        &self,
        ctx: &Self::Context,
        input: GetActAsGrantRevocationsRequest,
    ) -> Result<GetActAsGrantRevocationsResponse, ServiceError>;
}

/// LocalRp service trait
pub trait LocalRp {
    type Context;
    /// redeem-claim-ticket (request/response).
    fn redeem_claim_ticket(
        &self,
        ctx: &Self::Context,
        input: SignedLocalRpTicketRedemptionRequest,
    ) -> Result<LocalRpTicketRedemptionResponse, ServiceError>;
}

/// ApplicationClaims service trait
pub trait ApplicationClaims {
    type Context;
    /// get-claims (request/response).
    fn get_claims(
        &self,
        ctx: &Self::Context,
        input: SignedApplicationClaimsRequest,
    ) -> Result<ApplicationClaimsResponse, ServiceError>;
}

/// Device service trait
pub trait Device {
    type Context;
    /// enroll (request/response).
    fn enroll(
        &self,
        ctx: &Self::Context,
        input: EnrollDeviceRequest,
    ) -> Result<EnrollDeviceResponse, ServiceError>;
    /// create-enrollment-token (request/response).
    fn create_enrollment_token(
        &self,
        ctx: &Self::Context,
        input: DeviceCreateEnrollmentTokenRequest,
    ) -> Result<CreateDeviceEnrollmentTokenResponse, ServiceError>;
    #[allow(clippy::result_large_err)]
    /// authorize (request/response).
    fn authorize(
        &self,
        ctx: &Self::Context,
        input: DeviceAuthorizeRequest,
    ) -> Result<DeviceAuthorizeResponse, DeviceAuthorizeRefusal>;
    /// unenroll (request/response).
    fn unenroll(
        &self,
        ctx: &Self::Context,
        input: DeviceUnenrollRequest,
    ) -> Result<DeviceUnenrollResponse, ServiceError>;
    /// get-enrollment-status (request/response).
    fn get_enrollment_status(
        &self,
        ctx: &Self::Context,
        input: GetDeviceEnrollmentStatusRequest,
    ) -> Result<SignedDeviceEnrollmentStatus, ServiceError>;
}

/// HumanEndorsement service trait
pub trait HumanEndorsement {
    type Context;
    /// invitation (request/response).
    fn invitation(
        &self,
        ctx: &Self::Context,
        input: HumanTicket,
    ) -> Result<HumanInvitation, ServiceError>;
    /// deposit (request/response).
    fn deposit(
        &self,
        ctx: &Self::Context,
        input: SignedHumanAnswer,
    ) -> Result<EmptyRequest, ServiceError>;
    /// deposit-path (request/response).
    fn deposit_path(
        &self,
        ctx: &Self::Context,
        input: HumanDeposit,
    ) -> Result<EmptyRequest, ServiceError>;
}

/// TrustAdministration service trait
pub trait TrustAdministration {
    type Context;
    /// graph (request/response).
    fn graph(&self, ctx: &Self::Context, input: EmptyRequest) -> Result<TrustGraph, ServiceError>;
    /// preview (request/response).
    fn preview(
        &self,
        ctx: &Self::Context,
        input: TrustChange,
    ) -> Result<TrustPreview, ServiceError>;
    /// apply (request/response).
    fn apply(
        &self,
        ctx: &Self::Context,
        input_value: TrustPreview,
    ) -> Result<EmptyRequest, ServiceError>;
    /// evidence (request/response).
    fn evidence(
        &self,
        ctx: &Self::Context,
        input: HumanTicket,
    ) -> Result<SignedHumanAnswer, ServiceError>;
}

/// BrowserHuman service trait
pub trait BrowserHuman {
    type Context;
    /// status (request/response).
    fn status(
        &self,
        ctx: &Self::Context,
        input: EmptyRequest,
    ) -> Result<PersonalTrust, ServiceError>;
    /// request (request/response).
    fn request(
        &self,
        ctx: &Self::Context,
        input: HumanRequestTarget,
    ) -> Result<HumanRequest, ServiceError>;
    /// withdraw (request/response).
    fn withdraw(
        &self,
        ctx: &Self::Context,
        input: HumanTicket,
    ) -> Result<EmptyRequest, ServiceError>;
    /// inspect (request/response).
    fn inspect(
        &self,
        ctx: &Self::Context,
        input: HumanTicket,
    ) -> Result<HumanRequest, ServiceError>;
    /// confirm (request/response).
    fn confirm(
        &self,
        ctx: &Self::Context,
        input: HumanRequest,
    ) -> Result<EmptyRequest, ServiceError>;
    /// confirm-portable (request/response).
    fn confirm_portable(
        &self,
        ctx: &Self::Context,
        input: HumanRequest,
    ) -> Result<EmptyRequest, ServiceError>;
}
