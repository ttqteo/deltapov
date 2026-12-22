   */
  expand (object) {
    if (Array.isArray(object)) {
      return object.map((object) => this.expand(object))
    }
    if(!isRecursive(object)){
      return object
    }
    const separator = this.separator
    const result = {}
    for (let key of Object.keys(object)) {
      let val = object[key]
      const needsSeparate = !!~key.indexOf(separator)
      if (needsSeparate) {
        const subKeys = key.split(separator)
        const subObj = {}
        const thisKey = subKeys.shift()
        subObj[subKeys.join('.')] = val
        const subExpandedObj = this.expand(subObj)
        const thisVal = result[thisKey]
        val = this._merge(thisVal, subExpandedObj)
        key = thisKey
      }
      if (isArrayKey(key)) {
        const arrayKey = fromArrayKey(key)
        if (!result[arrayKey.name]) {
          const length = object[`${arrayKey.name}[length]`] || 0
          result[arrayKey.name] = new Array(length)
        }
        if (arrayKey.index !== null) {