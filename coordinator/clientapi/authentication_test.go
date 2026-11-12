/*
Copyright (c) Edgeless Systems GmbH

SPDX-License-Identifier: BUSL-1.1
*/

package clientapi

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/edgelesssys/marblerun/coordinator/manifest"
	"github.com/edgelesssys/marblerun/coordinator/multiupdate"
	dwrapper "github.com/edgelesssys/marblerun/coordinator/store/distributed/wrapper"
	"github.com/edgelesssys/marblerun/coordinator/user"
	"github.com/edgelesssys/marblerun/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOperationsRevalidateUser(t *testing.T) {
	ctx := context.Background()
	cert := mustParseCert(t, test.AdminCert)
	replacementPEM, _ := test.MustGenerateAdminTestCert()
	replacementCert := mustParseCert(t, replacementPEM)
	mnf := testManifest()
	mnf.Users["admin-2"] = manifest.User{
		Certificate: string(replacementPEM),
		Roles:       []string{"manifest-update"},
	}
	rawManifest, err := json.Marshal(mnf)
	require.NoError(t, err)

	operations := map[string]struct {
		permission user.Permission
		pending    bool
		run        func(*testing.T, *ClientAPI, *user.User) error
	}{
		"read secrets": {
			permission: user.NewPermission(user.PermissionReadSecret, []string{"secret-c"}),
			run: func(t *testing.T, api *ClientAPI, u *user.User) error {
				secrets, err := api.GetSecrets(ctx, []string{"secret-c"}, u)
				if err == nil {
					assert.Contains(t, secrets, "secret-c")
				} else {
					assert.Empty(t, secrets)
				}
				return err
			},
		},
		"write secrets": {
			permission: user.NewPermission(user.PermissionWriteSecret, []string{"secret-c"}),
			run: func(_ *testing.T, api *ClientAPI, u *user.User) error {
				return api.WriteSecrets(ctx, map[string]manifest.UserSecret{
					"secret-c": {Key: []byte("new secret")},
				}, u)
			},
		},
		"update packages": {
			permission: user.NewPermission(user.PermissionUpdatePackage, []string{"package-a"}),
			run: func(_ *testing.T, api *ClientAPI, u *user.User) error {
				_, _, _, err := api.UpdateManifest(ctx, []byte(`{"Packages":{"package-a":{"SecurityVersion":2}}}`), u)
				return err
			},
		},
		"update manifest": {
			permission: user.NewPermission(user.PermissionUpdateManifest, nil),
			run: func(t *testing.T, api *ClientAPI, u *user.User) error {
				_, _, missing, err := api.UpdateManifest(ctx, rawManifest, u)
				if err == nil {
					assert.Equal(t, 1, missing)
				}
				return err
			},
		},
		"acknowledge update": {
			permission: user.NewPermission(user.PermissionUpdateManifest, nil),
			pending:    true,
			run: func(t *testing.T, api *ClientAPI, u *user.User) error {
				_, _, missing, err := api.AcknowledgePendingUpdate(ctx, rawManifest, u)
				if err == nil {
					assert.Equal(t, 1, missing)
				}
				return err
			},
		},
		"cancel update": {
			permission: user.NewPermission(user.PermissionUpdateManifest, nil),
			pending:    true,
			run: func(_ *testing.T, api *ClientAPI, u *user.User) error {
				return api.CancelPendingUpdate(ctx, u)
			},
		},
	}
	changes := map[string]struct {
		initiallyDenied bool
		wantErr         string
	}{
		"unchanged":            {},
		"permission granted":   {initiallyDenied: true},
		"unrelated permission": {},
		"permission revoked":   {wantErr: "not allowed"},
		"deleted":              {wantErr: "reloading authenticated user"},
		"certificate replaced": {wantErr: "certificate changed since authentication"},
	}

	for operationName, operation := range operations {
		t.Run(operationName, func(t *testing.T) {
			for changeName, change := range changes {
				t.Run(changeName, func(t *testing.T) {
					api, _ := setupAPI(t, nil)
					_, err := api.SetManifest(ctx, rawManifest)
					require.NoError(t, err)

					tx, rollback, commit, err := dwrapper.WrapTransaction(ctx, api.txHandle)
					require.NoError(t, err)
					defer rollback()
					initial := user.NewUser("admin", cert)
					if !change.initiallyDenied {
						initial.Assign(operation.permission)
					}
					require.NoError(t, tx.PutUser(initial))
					if operation.pending {
						require.NoError(t, tx.PutPendingUpdate(multiupdate.New(rawManifest, []string{"admin", "admin-2"}, 2)))
					}
					require.NoError(t, commit(ctx))

					// Authenticate before the handler reads the request body.
					authenticated, err := api.VerifyUser(ctx, cert)
					require.NoError(t, err)

					// Commit a user change while the request is between authentication
					// and the protected operation, as a manifest update would.
					tx, rollback, commit, err = dwrapper.WrapTransaction(ctx, api.txHandle)
					require.NoError(t, err)
					defer rollback()
					current := user.NewUser("admin", cert)
					if changeName == "certificate replaced" {
						current = user.NewUser("admin", replacementCert)
					}
					if changeName != "permission revoked" {
						current.Assign(operation.permission)
					} else if len(operation.permission.ResourceID) > 0 {
						// Retain the action for a different resource only.
						current.Assign(user.NewPermission(operation.permission.ID(), []string{"unrelated"}))
					}
					if changeName == "unrelated permission" {
						permissionID := user.PermissionReadSecret
						if permissionID == operation.permission.ID() {
							permissionID = user.PermissionWriteSecret
						}
						current.Assign(user.NewPermission(permissionID, []string{"secret-b"}))
					}
					if changeName == "deleted" {
						require.NoError(t, tx.DeleteUser("admin"))
					} else {
						require.NoError(t, tx.PutUser(current))
					}
					require.NoError(t, commit(ctx))

					before := snapshotStore(t, api.txHandle)
					err = operation.run(t, api, authenticated)
					if change.wantErr != "" {
						require.ErrorContains(t, err, change.wantErr)
						assert.Equal(t, before, snapshotStore(t, api.txHandle), "denied requests must not change stored state")
					} else {
						require.NoError(t, err)
					}
				})
			}
		})
	}
}

func snapshotStore(t *testing.T, handle transactionHandle) map[string][]byte {
	t.Helper()
	tx, err := handle.BeginTransaction(context.Background())
	require.NoError(t, err)
	defer tx.Rollback()
	iter, err := tx.Iterator("")
	require.NoError(t, err)
	values := make(map[string][]byte)
	for iter.HasNext() {
		key, err := iter.GetNext()
		require.NoError(t, err)
		value, err := tx.Get(key)
		require.NoError(t, err)
		values[key] = append([]byte(nil), value...)
	}
	return values
}
