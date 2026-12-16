package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

type directoryStartSource interface {
	ObserveDirectorySource(context.Context, scim.Scope) (scimpostgres.DirectorySourceObservation, error)
	RequireDirectorySyncStartSource(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, scimpostgres.DirectorySourceObservation) error
}

// WithSCIMSource returns a selected copy that requires current native SCIM
// authority for new directory-sync generations. The borrowed source must
// match the exact tenant, organization, provider and connection at Start.
// It grants no administrator permission and leaves the original service
// unchanged. Exact committed recovery does not re-admit a closed source.
func (s *DirectorySyncService) WithSCIMSource(source *scimpostgres.GroupsService) (*DirectorySyncService, error) {
	if s == nil || s.provider == nil || source == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.scimSource = source
	selected.scimSourcePass = nil
	selected.scimSourcePassGroupWithdrawal = false
	return &selected, nil
}

// WithSCIMSourcePass returns a selected copy whose new Start atomically retains
// the configured native source's original before-first-User selector. Install
// DirectorySourceEpochMigrationSource and DirectorySyncSourcePassFrontierMigrationSource
// first, and retain the native encryption key for restart. Selection performs no
// admission or resource read, grants no administrator permission, and leaves the
// original service unchanged. Exact authorized recovery reuses the original
// creation even after source closure; it never creates a replacement selector.
func (s *DirectorySyncService) WithSCIMSourcePass(source *scimpostgres.GroupsService) (*DirectorySyncService, error) {
	if s == nil || s.provider == nil || source == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.scimSource = source
	selected.scimSourcePass = source
	selected.scimSourcePassGroupWithdrawal = false
	return &selected, nil
}

// WithManagedSCIMSource returns a selected copy that fences new Start commands
// through the exact managed SCIM owner. Selecting the source does not observe it
// or require it to be live: exact authorized replay must work after closure.
func (s *DirectorySyncService) WithManagedSCIMSource(source *scimpostgres.ManagedDirectoryStartSource) (*DirectorySyncService, error) {
	if s == nil || s.provider == nil || source == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.scimSource = source
	selected.scimSourcePass = nil
	selected.scimSourcePassGroupWithdrawal = false
	return &selected, nil
}

// The native selector is the only inventory authority. Its metadata copy and
// sealed bytes are retained solely for the same Start's atomic generation write.
type directoryStartSourcePass struct {
	start   scimpostgres.DirectoryUserInventoryStart
	binding scimpostgres.DirectoryUserInventoryStartBinding
	sealed  []byte
}

func prepareDirectoryStartSourcePass(ctx context.Context, source *scimpostgres.GroupsService,
	original scimpostgres.DirectorySourceObservation) (directoryStartSourcePass, error) {
	var selected directoryStartSourcePass
	var err error
	selected.start, err = source.PrepareDirectoryUserInventoryStart(ctx, original)
	if err != nil {
		return directoryStartSourcePass{}, err
	}
	selected.binding, err = source.DirectoryUserInventoryStartBinding(ctx, selected.start)
	if err != nil {
		return directoryStartSourcePass{}, err
	}
	selected.sealed, err = source.SealDirectoryUserInventoryStart(ctx, selected.start)
	if err != nil {
		clear(selected.sealed)
		return directoryStartSourcePass{}, err
	}
	return selected, nil
}

func (p *directorySyncStartPhase) executeSCIMSource(ctx context.Context, c *kernel.Coordinator,
	registry *kernel.ContributorRegistry, fields []identity.FeatureField) (identity.CommandResult, error) {
	var zero identity.CommandResult
	provider := p.service.provider
	query := providerRecovery(p.binding)
	caller := provider.kernelDecisionFor(p.binding.UserID, "identity.user", string(p.binding.UserID), p.binding.OperationID)
	observed, err := c.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return zero, err
	}
	if observed.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	if !observed.Absent {
		if observed.Record.Binding != p.binding {
			return zero, identity.ForbiddenError{}
		}
		return c.RecoverFeatureCommand(ctx, query, caller)
	}
	source, err := p.service.scimSource.ObserveDirectorySource(ctx, scim.Scope{TenantID: p.binding.TenantID,
		OrganizationID: organization.ID(provider.updateOrganization), ProviderID: string(p.request.ProviderID), ConnectionID: p.service.connection})
	if err != nil {
		return zero, err
	}
	field, err := source.Field()
	if err != nil {
		return zero, err
	}
	// The stable request-key intent selects this profile but not its
	// short-lived proof. Only a new execution command binds the observation.
	p.source = source
	executionFields := append(fields[:len(fields):len(fields)], field)
	if native := p.service.scimSourcePass; native != nil {
		selected, err := prepareDirectoryStartSourcePass(ctx, native, source)
		if err != nil {
			return zero, err
		}
		defer clear(selected.sealed)
		epoch, err := scimpostgres.DirectorySourcePassEpochField(selected.binding.Epoch)
		if err != nil {
			return zero, err
		}
		p.sourcePass = &selected
		executionFields = append(executionFields, epoch)
	}
	result, owned, err := p.executeStart(ctx, c, registry, executionFields)
	if owned || result.Binding.CommandID == "" {
		return result, err
	}
	// A concurrent request can win after the absence read. Observe its
	// actual claim and recover, rather than disclosing reservation output or
	// making another attempt with newly observed authority.
	observed, err = c.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return zero, err
	}
	if observed.Validate() != nil || observed.Absent {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if observed.Record.Binding != p.binding {
		return zero, identity.ForbiddenError{}
	}
	return c.RecoverFeatureCommand(ctx, query, caller)
}
