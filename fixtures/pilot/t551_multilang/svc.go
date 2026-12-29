package main

import "os/exec"

func handler(cmd string) {
	exec.Command("sh", "-c", cmd).Run()
}

func main() {
	handler("echo hi")
}
