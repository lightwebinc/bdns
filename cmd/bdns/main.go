// Command bdns publishes DNS zones as chains of signed records and renders
// them for a DNS server. Nothing but -version is built yet.
package main

import (
	"flag"
	"fmt"
	"os"
)

var version = "dev"

func main() {
	v := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *v {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "bdns: no commands yet")
	os.Exit(2)
}
