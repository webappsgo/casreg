package scheduler

import (
	"errors"
)

// RegisterSAMLRotationTask registers the daily SAML key rotation callback.
func (s *Scheduler) RegisterSAMLRotationTask(run Task) error {
	if s == nil || run == nil {
		return errors.New("SAML certificate rotation task requires a scheduler and callback")
	}
	return s.Register("saml_cert_rotation", "SAML service-provider certificate rotation", "30 3 * * *", "global", true, run)
}
