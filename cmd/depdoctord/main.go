package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/aryakoste/depdoctor/core"
	"github.com/aryakoste/depdoctor/ecosystems/gomod"
	"github.com/aryakoste/depdoctor/ecosystems/maven"
	"github.com/aryakoste/depdoctor/ecosystems/node"
	"github.com/aryakoste/depdoctor/ecosystems/python"
	"github.com/aryakoste/depdoctor/explain"
	"github.com/aryakoste/depdoctor/osv"
	"github.com/aryakoste/depdoctor/storage"
	"github.com/aryakoste/depdoctor/web"
)

func main() {
	var (
		addr   = flag.String("addr", "127.0.0.1:7777", "address to listen on")
		dbPath = flag.String("db", "", "path to SQLite file (default: ~/.depdoctor/depdoctor.db)")
	)
	flag.Parse()

	db, err := storage.Open(*dbPath)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	orch := &core.ScanOrchestrator{
		Plugins: []core.Plugin{
			node.New(),
			gomod.New(),
			maven.New(),
			python.New(),
		},
		OSVQuery: osv.Query,
		Logger: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "warn: "+format+"\n", args...)
		},
	}

	srv, err := web.New(db, orch, explain.New())
	if err != nil {
		log.Fatalf("init web: %v", err)
	}

	log.Printf("depdoctord listening on http://%s", *addr)
	if err := http.ListenAndServe(*addr, srv.Router()); err != nil {
		log.Fatal(err)
	}
}
