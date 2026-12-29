package legacy

func deadHelper(input string) string {
	return dbQuery("SELECT * FROM audit WHERE id = " + input)
}

func dbQuery(q string) string {
	return q
}
