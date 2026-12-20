package resources

import "testing"

func TestTelemetryInitialCPU(t *testing.T) {
	s := New()
	s.cpu = func() (float64, error) { return 3.5, nil }
	a := s.Sample()
	if a.CPUPercent != nil || *a.ProcessCPUSeconds != 3.5 {
		t.Fatal(a)
	}
	*a.ProcessCPUSeconds = 4
	if *s.Sample().ProcessCPUSeconds != 3.5 {
		t.Fatal("shared cache")
	}
}
