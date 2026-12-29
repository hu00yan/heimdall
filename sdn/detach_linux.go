package main

import "syscall"

var sysProcAttrDetach = syscall.SysProcAttr{Setsid: true}
