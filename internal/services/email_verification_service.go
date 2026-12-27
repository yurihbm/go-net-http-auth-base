package services

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"time"

	"go-net-http-auth-base/internal/domain"
)

type emailVerificationService struct {
	tokens               domain.TokenService
	emailProvider        domain.EmailProvider
	emailChangeRevertURL string
	oauthLinkRevertURL   string

	organizationInvitationURL string
}

func NewEmailVerificationService(tokens domain.TokenService, emailProvider domain.EmailProvider, emailChangeRevertURL string, oauthLinkRevertURL string, organizationInvitationURL string) domain.EmailVerificationService {
	return &emailVerificationService{
		tokens:                    tokens,
		emailProvider:             emailProvider,
		emailChangeRevertURL:      emailChangeRevertURL,
		oauthLinkRevertURL:        oauthLinkRevertURL,
		organizationInvitationURL: organizationInvitationURL,
	}
}

func (s *emailVerificationService) SendEmailChangeCode(ctx context.Context, newEmail string, code string) error {
	return s.emailProvider.Send(ctx, codeEmail(newEmail, "Confirm your new email address", "email change code", code,
		"Enter it in the browser where you requested the change to confirm it as the email of your account.", domain.EmailChangeCodeTTL,
		"Never share this code with anyone. If you did not request this change, ignore this email."))
}

func (s *emailVerificationService) SendEmailChangedNotice(ctx context.Context, revert domain.EmailChangeRevert) error {
	link, err := s.tokenLink(ctx, s.emailChangeRevertURL, domain.GenerateTokenDTO{
		Subject:  revert.UserUUID,
		Audience: domain.TokenAudienceEmailChangeRevert,
		Payload: map[string]any{
			"old_email":  revert.OldEmail,
			"new_email":  revert.NewEmail,
			"ver":        revert.Version,
			"changed_at": revert.ChangedAt,
		},
	})
	if err != nil {
		return err
	}

	return s.emailProvider.Send(ctx, domain.EmailMessage{
		To:      revert.OldEmail,
		Subject: "Your email address was changed",
		Text:    fmt.Sprintf("The email address of your account was changed to %s. If this wasn't you, revert the change and sign out every device by opening this link: %s", revert.NewEmail, link),
		HTML:    fmt.Sprintf(`<p>The email address of your account was changed to %s. If this wasn't you, <a href="%s">revert the change and sign out every device</a>.</p>`, html.EscapeString(revert.NewEmail), html.EscapeString(link)),
	})
}

func (s *emailVerificationService) VerifyEmailChangeRevertToken(ctx context.Context, token string) (*domain.EmailChangeRevert, error) {
	tokenData, err := s.tokens.VerifyToken(ctx, domain.VerifyTokenDTO{
		Token:    token,
		Audience: domain.TokenAudienceEmailChangeRevert,
	})
	if err != nil {
		return nil, err
	}

	payload, _ := tokenData.Payload.(map[string]any)
	oldEmail, _ := payload["old_email"].(string)
	newEmail, _ := payload["new_email"].(string)
	version, hasVersion := payload["ver"].(float64)
	changedAt, hasChangedAt := payload["changed_at"].(float64)
	if oldEmail == "" || newEmail == "" || !hasVersion || !hasChangedAt {
		return nil, ErrInvalidToken
	}

	return &domain.EmailChangeRevert{
		UserUUID:  tokenData.Subject,
		OldEmail:  oldEmail,
		NewEmail:  newEmail,
		Version:   int(version),
		ChangedAt: int64(changedAt),
	}, nil
}

func (s *emailVerificationService) SendStepUpCode(ctx context.Context, email string, code string) error {
	return s.emailProvider.Send(ctx, codeEmail(email, "Your verification code", "verification code", code,
		"", domain.StepUpCodeTTL,
		"If you did not request it, ignore this email."))
}

func (s *emailVerificationService) SendSignupCode(ctx context.Context, email string, code string) error {
	return s.emailProvider.Send(ctx, codeEmail(email, "Your sign-up code", "sign-up code", code,
		"Enter it in the browser where you started creating your account.", domain.SignupCodeTTL,
		"Never share this code with anyone. If you did not try to create an account, ignore this email."))
}

func (s *emailVerificationService) SendPasswordResetCode(ctx context.Context, email string, code string) error {
	return s.emailProvider.Send(ctx, codeEmail(email, "Reset your password", "password reset code", code,
		"Enter it in the browser where you requested the reset to choose a new password.", domain.PasswordResetTTL,
		"Never share this code with anyone. If you did not request a password reset, ignore this email."))
}

func (s *emailVerificationService) SendPasswordChangedNotice(ctx context.Context, email string) error {
	return s.emailProvider.Send(ctx, domain.EmailMessage{
		To:      email,
		Subject: "Your password was changed",
		Text:    "The password of your account was changed. If this wasn't you, reset your password right away to take back your account.",
		HTML:    "<p>The password of your account was changed. If this wasn't you, reset your password right away to take back your account.</p>",
	})
}

func (s *emailVerificationService) SendOrganizationInvitation(ctx context.Context, email string, organizationName string) error {
	days := int(domain.OrganizationInvitationTTL.Hours() / 24)
	return s.emailProvider.Send(ctx, domain.EmailMessage{
		To:      email,
		Subject: "You were invited to join " + organizationName,
		Text: fmt.Sprintf("You were invited to join %s. Sign in or create an account with this email address to accept or decline the invitation: %s. The invitation expires in %d days.",
			organizationName, s.organizationInvitationURL, days),
		HTML: fmt.Sprintf(`<p>You were invited to join <strong>%s</strong>. <a href="%s">Sign in or create an account</a> with this email address to accept or decline the invitation. The invitation expires in %d days.</p>`,
			html.EscapeString(organizationName), html.EscapeString(s.organizationInvitationURL), days),
	})
}

func codeEmail(to string, subject string, label string, code string, instructions string, ttl time.Duration, warning string) domain.EmailMessage {
	body := fmt.Sprintf("It expires in %d minutes.", int(ttl.Minutes()))
	if instructions != "" {
		body = instructions + " " + body
	}
	return domain.EmailMessage{
		To:      to,
		Subject: subject,
		Text:    fmt.Sprintf("Your %s is %s. %s %s", label, code, body, warning),
		HTML:    fmt.Sprintf("<p>Your %s is <strong>%s</strong>. %s</p><p>%s</p>", label, html.EscapeString(code), html.EscapeString(body), html.EscapeString(warning)),
	}
}

func (s *emailVerificationService) SendOAuthSignupCode(ctx context.Context, email string, code string, provider domain.OAuthProviderName) error {
	name := oauthProviderDisplayName(provider)
	return s.emailProvider.Send(ctx, codeEmail(email, "Your sign-in code", "sign-in code", code,
		fmt.Sprintf("Someone is signing in with a %s account that uses this email. Entering this code signs them in, and the %s account is linked to the account for this email (or a new account is created). Only enter it in the browser where you started signing in.", name, name),
		domain.SignupCodeTTL,
		"Never share this code with anyone. If you did not try to sign in, ignore this email."))
}

func oauthProviderDisplayName(provider domain.OAuthProviderName) string {
	switch provider {
	case domain.OAuthProviderGoogle:
		return "Google"
	case domain.OAuthProviderGitHub:
		return "GitHub"
	case domain.OAuthProviderMicrosoft:
		return "Microsoft"
	default:
		return string(provider)
	}
}

func (s *emailVerificationService) tokenLink(ctx context.Context, baseURL string, dto domain.GenerateTokenDTO) (string, error) {
	token, err := s.tokens.GenerateToken(ctx, dto)
	if err != nil {
		return "", err
	}

	link, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	query := link.Query()
	query.Set("token", token)
	link.RawQuery = query.Encode()

	return link.String(), nil
}

func (s *emailVerificationService) SendOAuthLinkedNotice(ctx context.Context, to string, revert domain.OAuthLinkRevert) error {
	link, err := s.tokenLink(ctx, s.oauthLinkRevertURL, domain.GenerateTokenDTO{
		Subject:  revert.UserUUID,
		Audience: domain.TokenAudienceOAuthLinkRevert,
		Payload: map[string]any{
			"link_uuid": revert.LinkUUID,
			"provider":  string(revert.Provider),
		},
	})
	if err != nil {
		return err
	}

	name := oauthProviderDisplayName(revert.Provider)
	return s.emailProvider.Send(ctx, domain.EmailMessage{
		To:      to,
		Subject: "A sign-in provider was linked to your account",
		Text:    fmt.Sprintf("%s was linked to your account. If this wasn't you, undo it and sign out every device by opening this link: %s", name, link),
		HTML:    fmt.Sprintf(`<p>%s was linked to your account. If this wasn't you, <a href="%s">undo it and sign out every device</a>.</p>`, html.EscapeString(name), html.EscapeString(link)),
	})
}

func (s *emailVerificationService) VerifyOAuthLinkRevertToken(ctx context.Context, token string) (*domain.OAuthLinkRevert, error) {
	tokenData, err := s.tokens.VerifyToken(ctx, domain.VerifyTokenDTO{
		Token:    token,
		Audience: domain.TokenAudienceOAuthLinkRevert,
	})
	if err != nil {
		return nil, err
	}

	payload, _ := tokenData.Payload.(map[string]any)
	linkUUID, _ := payload["link_uuid"].(string)
	provider, _ := payload["provider"].(string)
	if linkUUID == "" || provider == "" {
		return nil, ErrInvalidToken
	}

	return &domain.OAuthLinkRevert{
		UserUUID: tokenData.Subject,
		LinkUUID: linkUUID,
		Provider: domain.OAuthProviderName(provider),
	}, nil
}
