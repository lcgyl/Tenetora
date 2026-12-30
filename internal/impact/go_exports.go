package impact

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"reflect"
)

// Complete staged files provide declaration context for grouped exports. The
// patch recognizer remains a fallback for incomplete/unparseable declarations.
func goExports(raw []byte) map[string]string {
	result := map[string]string{}
	set := token.NewFileSet()
	file, _ := parser.ParseFile(set, "impact.go", raw, parser.AllErrors|parser.SkipObjectResolution)
	if file == nil {
		return result
	}
	render := func(node any) string { var b bytes.Buffer; _ = printer.Fprint(&b, set, node); return b.String() }
	for _, decl := range file.Decls {
		switch node := decl.(type) {
		case *ast.FuncDecl:
			if node.Name != nil && ast.IsExported(node.Name.Name) {
				key := "func:" + node.Name.Name
				if node.Recv != nil {
					for _, field := range node.Recv.List {
						key += ":" + render(field.Type)
					}
				}
				result[key] = hash([]byte(render(node.Type)))
			}
		case *ast.GenDecl:
			constContext := ""
			if node.Tok == token.CONST {
				constContext = hash([]byte(render(node)))
			}
			for _, spec := range node.Specs {
				switch item := spec.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						result["type:"+item.Name.Name] = hash([]byte(render(item)))
					}
				case *ast.ValueSpec:
					valueContext := ""
					if node.Tok != token.CONST {
						valueContext = hash([]byte(render(item)))
					}
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							if node.Tok == token.CONST {
								// An exported constant can inherit expressions/types or depend on
								// iota/other members. Bind the containing declaration context.
								result["const:"+name.Name] = constContext
							} else {
								result[node.Tok.String()+":"+name.Name] = valueContext
							}
						}
					}
				}
			}
		}
	}
	return result
}
func goExportChanged(before, after []byte) bool {
	return !reflect.DeepEqual(goExports(before), goExports(after))
}
