//go:build enclave

/*
Copyright (c) Edgeless Systems GmbH

SPDX-License-Identifier: BUSL-1.1
*/

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/edgelesssys/ego/enclave"
	"github.com/edgelesssys/marblerun/coordinator/constants"
	"github.com/edgelesssys/marblerun/coordinator/quote/ertvalidator"
	"github.com/edgelesssys/marblerun/coordinator/seal"
	"github.com/edgelesssys/marblerun/internal/logging"
	"github.com/edgelesssys/marblerun/util"
	"go.uber.org/zap"
)

func main() {
	log, err := logging.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create logger: %s\n", err)
		os.Exit(1)
	}
	if err := checkSimulationMode(); err != nil {
		log.Fatal("Unsupported enclave execution mode", zap.Error(err))
	}
	validator := ertvalidator.NewERTValidator(log)
	issuer := ertvalidator.NewERTIssuer()
	sealDirPrefix := filepath.Join(filepath.FromSlash("/edg"), "hostfs")
	sealDir := util.Getenv(constants.SealDir, constants.SealDirDefault())
	sealDir = filepath.Join(sealDirPrefix, sealDir)
	sealer := seal.NewAESGCMSealer(log)
	run(log, validator, issuer, sealDir, sealer)
}

// checkSimulationMode rejects a runtime mode that does not match the build.
// Edgeless RT returns an all-zero seal key ID when running in simulation mode.
func checkSimulationMode() error {
	id, err := enclave.GetSealKeyID()
	if err != nil {
		return fmt.Errorf("determining enclave execution mode: %w", err)
	}
	if bytes.Equal(id, make([]byte, 16)) != constants.IsSimulationMode {
		return fmt.Errorf("enclave execution mode does not match Coordinator build (simulation=%t)", constants.IsSimulationMode)
	}
	return nil
}
