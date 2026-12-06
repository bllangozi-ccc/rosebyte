package main

import "fmt"

func run() error {
	if err := step(); err != nil {
		return err
	}
	fmt.Println("ok")
	return nil
}
