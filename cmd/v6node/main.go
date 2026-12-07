package main

import (
	"os"

	"v6node/internal/agent"
)

func main() {
	os.Exit(agent.RunCLI(os.Args[1:]))
}
