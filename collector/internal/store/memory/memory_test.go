package memory_test

import (
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/store/storetest"
)

func TestContract(t *testing.T)     { storetest.Run(t, memory.New()) }
func TestWorkContract(t *testing.T) { storetest.WorkContract(t, memory.New()) }
func TestSumsContract(t *testing.T) { storetest.SumsContract(t, memory.New()) }
