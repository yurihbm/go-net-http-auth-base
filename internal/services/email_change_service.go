package services

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go-net-http-auth-base/internal/domain"
)

type emailChangeService struct {
	usersRepository            domain.UsersRepository
	emailVerification          domain.EmailVerificationService
	sessionsRepository         domain.SessionsRepository
	authRepository             domain.AuthRepository
	sessionChallengeRepository domain.SessionChallengeRepository
	limiter                    domain.EmailSendLimiter
	transactor                 domain.Transactor
	hmacKey                    []byte
	now                        func() time.Time
}

func NewEmailChangeService(
	usersRepository domain.UsersRepository,
	emailVerification domain.EmailVerificationService,
	sessionsRepository domain.SessionsRepository,
	authRepository domain.AuthRepository,
	sessionChallengeRepository domain.SessionChallengeRepository,
	limiter domain.EmailSendLimiter,
	transactor domain.Transactor,
	hmacKey []byte,
	now func() time.Time,
) domain.EmailChangeService {
	return &emailChangeService{
		usersRepository:            usersRepository,
		emailVerification:          emailVerification,
		sessionsRepository:         sessionsRepository,
		authRepository:             authRepository,
		sessionChallengeRepository: sessionChallengeRepository,
		limiter:                    limiter,
		transactor:                 transactor,
		hmacKey:                    hmacKey,
		now:                        now,
	}
}

func (s *emailChangeService) RequestEmailChange(ctx context.Context, actor domain.Actor, sessionUUID string, email string) error {
	if actor.UUID == "" {
		return domain.NewUnauthorizedError("users.emailChange.unauthorized")
	}

	user, err := s.usersRepository.FindByUUID(ctx, actor.UUID)
	if err != nil {
		return err
	}

	if isEmailChangeLocked(user, s.now()) {
		return domain.NewConflictError("users.emailChange.locked")
	}

	newEmail := normalizeEmail(email)
	if newEmail == user.Email {
		return domain.NewValidationError("users.emailChange.unchanged", map[string]string{
			"email": "must differ from the current email",
		})
	}

	existing, err := s.usersRepository.FindByEmail(ctx, newEmail)
	var notFoundErr *domain.NotFoundError
	if err != nil && !errors.As(err, &notFoundErr) {
		return err
	}
	if existing != nil {
		return domain.NewConflictError("users.email.conflict")
	}

	if err := ensureEmailNotReserved(ctx, s.usersRepository, newEmail); err != nil {
		return err
	}

	code, err := generateOTP()
	if err != nil {
		return domain.NewInternalServerError("users.emailChange.codeGenerationFailed", err)
	}

	// The new code only replaces the old one when the address may receive another email.
	err = s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		err := s.sessionChallengeRepository.Upsert(ctx, domain.SessionChallenge{
			UserUUID:     user.UUID,
			SessionUUID:  sessionUUID,
			Purpose:      domain.SessionChallengeEmailChange,
			NewEmail:     newEmail,
			EmailVersion: user.EmailVersion,
			CodeHash:     s.hashEmailChangeCode(sessionUUID, code),
			ExpiresAt:    s.now().Add(domain.EmailChangeCodeTTL).Unix(),
		}, domain.EmailChangeCooldown)
		if err != nil {
			return err
		}
		return s.limiter.ReserveSend(ctx, newEmail, domain.EmailSendCooldown, domain.EmailSendWindow, domain.EmailMaxSendsPerWindow)
	})
	if err != nil {
		return err
	}

	return sendOrRollback(ctx, "users.emailChange.sendFailed",
		func() error { return s.emailVerification.SendEmailChangeCode(ctx, newEmail, code) },
		func() error {
			return s.sessionChallengeRepository.Delete(ctx, sessionUUID, domain.SessionChallengeEmailChange)
		},
	)
}

func (s *emailChangeService) ConfirmEmailChange(ctx context.Context, actor domain.Actor, sessionUUID string, code string) (*domain.User, error) {
	if actor.UUID == "" {
		return nil, domain.NewUnauthorizedError("users.emailChange.unauthorized")
	}

	// The challenge is read first only to know which address the guess counts against.
	found, err := s.sessionChallengeRepository.Find(ctx, actor.UUID, sessionUUID, domain.SessionChallengeEmailChange)
	if err != nil {
		return nil, err
	}

	var challenge *domain.SessionChallenge
	err = guessCode(ctx, s.limiter, found.NewEmail, s.hashEmailChangeCode(sessionUUID, code), domain.ErrEmailChangeInvalidCode, func() (string, error) {
		attempted, err := s.sessionChallengeRepository.Attempt(ctx, actor.UUID, sessionUUID, domain.SessionChallengeEmailChange, domain.EmailChangeMaxAttempts)
		if err != nil {
			return "", err
		}
		if attempted.NewEmail != found.NewEmail {
			return "", domain.ErrEmailChangeNoChallenge
		}
		challenge = attempted
		return attempted.CodeHash, nil
	})
	if err != nil {
		return nil, err
	}

	user, err := s.usersRepository.FindByUUID(ctx, actor.UUID)
	if err != nil {
		return nil, err
	}

	// The challenge is bound to the email version it was requested for: once
	// the email changes (even back to the same value), it stops working.
	if user.EmailVersion != challenge.EmailVersion {
		return nil, domain.NewUnauthorizedError("users.emailChange.staleToken")
	}

	now := s.now()
	if isEmailChangeLocked(user, now) {
		return nil, domain.NewConflictError("users.emailChange.locked")
	}

	var updated *domain.User
	err = s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		var err error
		updated, err = s.usersRepository.UpdateEmail(ctx, user.UUID, challenge.NewEmail, challenge.EmailVersion, &now)
		if err != nil {
			return err
		}
		if err := ensureEmailNotReserved(ctx, s.usersRepository, challenge.NewEmail); err != nil {
			return err
		}
		return s.sessionsRepository.DeleteAllByUser(ctx, user.UUID)
	})
	if err != nil {
		return nil, err
	}

	notice := domain.EmailChangeRevert{
		UserUUID:  updated.UUID,
		OldEmail:  user.Email,
		NewEmail:  updated.Email,
		Version:   updated.EmailVersion,
		ChangedAt: updated.EmailChangedAt,
	}
	if err := s.emailVerification.SendEmailChangedNotice(ctx, notice); err != nil {
		slog.ErrorContext(ctx, "email changed notice failed", "error", err, "user_uuid", updated.UUID)
	}

	return updated, nil
}

// The revert token is single use because the revert bumps the version, and the
// email change lock guarantees no other change happened since the token was issued.
func (s *emailChangeService) RevertEmailChange(ctx context.Context, token string) (*domain.User, error) {
	revert, err := s.emailVerification.VerifyEmailChangeRevertToken(ctx, token)
	if err != nil {
		return nil, err
	}

	user, err := s.usersRepository.FindByUUID(ctx, revert.UserUUID)
	if err != nil {
		return nil, err
	}

	if user.Email != revert.NewEmail || user.EmailVersion != revert.Version {
		return nil, domain.NewUnauthorizedError("users.emailChange.staleToken")
	}

	var restored *domain.User
	err = s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		var err error
		restored, err = s.usersRepository.UpdateEmail(ctx, user.UUID, revert.OldEmail, revert.Version, nil)
		if err != nil {
			return err
		}
		if err := s.sessionsRepository.DeleteAllByUser(ctx, user.UUID); err != nil {
			return err
		}
		return s.authRepository.DeleteOAuthProvidersCreatedSince(ctx, user.UUID, time.Unix(revert.ChangedAt, 0))
	})
	if err != nil {
		return nil, err
	}

	return restored, nil
}

func (s *emailChangeService) hashEmailChangeCode(sessionUUID string, code string) string {
	return hashOTP(s.hmacKey, "email-change:"+sessionUUID, code)
}
