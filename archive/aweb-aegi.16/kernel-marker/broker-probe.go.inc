
func TestReadKernelRetainedWakeMarker(t *testing.T) {
	home := os.Getenv("AWEB_TEST_RETAINED_WAKE_HOME")
	if home == "" {
		t.Skip("needs a disposable kernel receipt")
	}
	if _, err := READ_KERNEL_RECEIPT; err != nil {
		t.Fatalf("kernel marker rejected: %v", err)
	}
	t.Log("kernel marker accepted")
}
