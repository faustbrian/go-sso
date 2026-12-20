package saml_test

import (
	"fmt"

	"github.com/faustbrian/go-sso/saml"
)

func ExampleNewNameIDFormatPolicy() {
	policy, err := saml.NewNameIDFormatPolicy([]string{saml.NameIDFormatPersistent})
	if err != nil {
		panic(err)
	}
	// Select this value on the installed native SAML profile. It does not
	// authenticate a response or change the signed NameID into another format.
	fmt.Println(policy.Allows(saml.NameIDFormatPersistent))
	fmt.Println(policy.Allows(saml.NameIDFormatEmailAddress))
	// Output:
	// true
	// false
}
