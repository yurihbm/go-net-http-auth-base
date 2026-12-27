package services

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go-net-http-auth-base/internal/domain"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type passwordService struct {
	passwordResetRepository domain.PasswordResetRepository
	usersRepository         domain.UsersRepository
	sessionsRepository      domain.SessionsRepository
	limiter                 domain.EmailSendLimiter
	transactor              domain.Transactor
	emails                  domain.EmailVerificationService
	hmacKey                 []byte
	now                     func() time.Time
}

func NewPasswordService(
	passwordResetRepository domain.PasswordResetRepository,
	usersRepository domain.UsersRepository,
	sessionsRepository domain.SessionsRepository,
	limiter domain.EmailSendLimiter,
	transactor domain.Transactor,
	emails domain.EmailVerificationService,
	hmacKey []byte,
	now func() time.Time,
) domain.PasswordService {
	return &passwordService{
		passwordResetRepository: passwordResetRepository,
		usersRepository:         usersRepository,
		sessionsRepository:      sessionsRepository,
		limiter:                 limiter,
		transactor:              transactor,
		emails:                  emails,
		hmacKey:                 hmacKey,
		now:                     now,
	}
}

// RequestReset answers the same way for known and unknown addresses: an
// unknown one gets a UUID without a row, so the cookie never reveals whether
// the account exists.
func (s *passwordService) RequestReset(ctx context.Context, email string) (string, error) {
	email = normalizeEmail(email)
	if err := s.limiter.ReserveSend(ctx, email, domain.EmailSendCooldown, domain.EmailSendWindow, domain.EmailMaxSendsPerWindow); err != nil {
		return "", err
	}

	resetUUID, err := uuid.NewV7()
	if err != nil {
		return "", domain.NewInternalServerError("auth.passwordReset.codeGenerationFailed", err)
	}

	user, err := s.usersRepository.FindByEmail(ctx, email)
	if _, ok := errors.AsType[*domain.NotFoundError](err); ok {
		return resetUUID.String(), nil
	}
	if err != nil {
		return "", err
	}

	code, err := generateOTP()
	if err != nil {
		return "", domain.NewInternalServerError("auth.passwordReset.codeGenerationFailed", err)
	}

	created, err := s.passwordResetRepository.Create(ctx, domain.PasswordReset{
		UUID:         resetUUID.String(),
		UserUUID:     user.UUID,
		Email:        user.Email,
		EmailVersion: user.EmailVersion,
		CodeHash:     s.hashCode(resetUUID.String(), code),
		ExpiresAt:    s.now().Add(domain.PasswordResetTTL).Unix(),
	})
	if err != nil {
		return "", err
	}

	err = sendOrRollback(ctx, "auth.passwordReset.sendFailed",
		func() error { return s.emails.SendPasswordResetCode(ctx, user.Email, code) },
		func() error { return s.passwordResetRepository.Delete(ctx, created.UUID) },
	)
	if err != nil {
		return "", err
	}
	return created.UUID, nil
}

func (s *passwordService) ResetPassword(ctx context.Context, resetUUID string, dto domain.ResetPasswordDTO) (*domain.User, error) {
	reset, err := s.passwordResetRepository.FindByUUID(ctx, resetUUID)
	if err != nil {
		return nil, err
	}

	codeHash := s.hashCode(resetUUID, dto.Code)
	err = guessCode(ctx, s.limiter, reset.Email, codeHash, domain.ErrPasswordResetInvalidCode, func() (string, error) {
		attempted, err := s.passwordResetRepository.Attempt(ctx, resetUUID, domain.PasswordResetMaxAttempts)
		if err != nil {
			return "", err
		}
		return attempted.CodeHash, nil
	})
	if err != nil {
		return nil, err
	}

	passwordHash, err := hashPassword(dto.Password)
	if err != nil {
		return nil, err
	}

	var updated *domain.User
	err = s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		consumed, err := s.passwordResetRepository.Consume(ctx, resetUUID, codeHash)
		if err != nil {
			return err
		}

		// The reset is bound to the email version it was requested for, so an
		// email change in between makes it stop working.
		updated, err = s.usersRepository.UpdatePassword(ctx, consumed.UserUUID, passwordHash, &consumed.EmailVersion)
		if err != nil {
			return err
		}
		if err := s.sessionsRepository.DeleteAllByUser(ctx, updated.UUID); err != nil {
			return err
		}
		return s.passwordResetRepository.DeleteByUser(ctx, updated.UUID)
	})
	if err != nil {
		return nil, err
	}

	s.sendChangedNotice(ctx, updated)
	return updated, nil
}

func (s *passwordService) ChangePassword(ctx context.Context, actor domain.Actor, sessionUUID string, dto domain.ChangePasswordDTO) error {
	if actor.UUID == "" {
		return domain.NewUnauthorizedError("users.password.unauthorized")
	}

	passwordHash, err := hashPassword(dto.NewPassword)
	if err != nil {
		return err
	}

	var updated *domain.User
	err = s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		var err error
		updated, err = s.usersRepository.UpdatePassword(ctx, actor.UUID, passwordHash, nil)
		if err != nil {
			return err
		}
		if err := s.sessionsRepository.DeleteOthersByUser(ctx, updated.UUID, sessionUUID); err != nil {
			return err
		}
		return s.passwordResetRepository.DeleteByUser(ctx, updated.UUID)
	})
	if err != nil {
		return err
	}

	s.sendChangedNotice(ctx, updated)
	return nil
}

func (s *passwordService) sendChangedNotice(ctx context.Context, user *domain.User) {
	if err := s.emails.SendPasswordChangedNotice(ctx, user.Email); err != nil {
		slog.ErrorContext(ctx, "password changed notice failed", "error", err, "user_uuid", user.UUID)
	}
}

func (s *passwordService) hashCode(resetUUID string, code string) string {
	return hashOTP(s.hmacKey, "password-reset:"+resetUUID, code)
}

func hashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", domain.NewInternalServerError("users.password.hashingFailed", err)
	}
	return string(hash), nil
}
