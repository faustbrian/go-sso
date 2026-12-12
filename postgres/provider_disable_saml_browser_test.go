package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestProviderDisableSAMLBrowserRejectsUnselectedService(t *testing.T) {
	for _, candidate := range []*ProviderDisableBrowserService{nil, {}} {
		service, ok := any(candidate).(interface {
			ProviderDisableSAML(context.Context, sso.ProviderDisableRequest) (sso.ProviderDisableResult, error)
		})
		if !ok {
			t.Fatal("original browser disable service does not expose the named SAML operation")
		}
		out, err := service.ProviderDisableSAML(context.Background(), sso.ProviderDisableRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderDisableResult{}) {
			t.Fatal("unselected browser service acquired SAML disablement or disclosed custody", err)
		}
	}
}
