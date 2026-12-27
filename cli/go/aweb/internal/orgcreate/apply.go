package orgcreate

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
)

// Apply signs record, the organisation's definition, with the controller key
// that home retained from founding domain, and publishes it at the registry
// that founding used; an organisation whose key its key holder keeps has the
// holder sign and publish it. The home's founder must still be an admin. If supplied,
// check verifies the proposed configuration with that authority established.
func Apply(ctx context.Context, home, domain string, client *awid.RegistryClient, record map[string]any, check func() error) error {
	op, done, err := openFounderTeam(home, "admin:"+domain)
	if err != nil {
		return err
	}
	defer done()
	keys, err := op.keys()
	if err != nil {
		return err
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	s := op.state
	if err := op.currentMembership(ctx, client, op.adminTeam(), keys[1]); err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	if holder := op.asker(keys[1], true); holder != nil {
		// The holder signs and publishes for an admin, which the founder
		// was just read to be.
		if err := holder.PublishRecord(ctx, record); err != nil {
			return err
		}
		_, err := op.publishedByHolder(ctx, client, record)
		return err
	}
	signed, err := awid.SignOrganisationRecord(record, s.Domain, s.Registry, keys[0])
	if err != nil {
		return err
	}
	if _, err := client.ReplaceOrganisationRecordAt(ctx, s.Registry, s.Domain, signed, keys[0]); err != nil {
		return err
	}
	namespace, _, err := client.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil {
		return err
	}
	if err := op.namespace(namespace); err != nil {
		return err
	}
	published, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
	if err != nil {
		return err
	}
	if !equal(published, signed) {
		return refuse("organisation_record_conflict", "The registry holds another record than the one just applied. Run aweb org plan to see how it differs.")
	}
	return nil
}
