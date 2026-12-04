//! Convert declarative data at the Python boundary without evaluating source text.

use airlock_machine_core::{model::QubesScalar, qubes_snapshot::VolumeIdentity};
use anyhow::{Result, bail};
use pyo3::{
    prelude::*,
    types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple},
};
use serde_json::Value;

/// Construct ordinary Python values for upstream property descriptors and volume constructors.
pub fn python<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(value) => value.into_pyobject(py)?.to_owned().into_any(),
        Value::Number(value) => python_number(py, value)?,
        Value::String(value) => value.into_pyobject(py)?.into_any(),
        Value::Array(values) => {
            let items = values
                .iter()
                .map(|value| python(py, value))
                .collect::<PyResult<Vec<_>>>()?;
            PyList::new(py, items)?.into_any()
        }
        Value::Object(values) => {
            let dictionary = PyDict::new(py);
            for (key, value) in values {
                dictionary.set_item(key, python(py, value)?)?;
            }

            dictionary.into_any()
        }
    })
}

/// Pass scalar property values to Qubes' upstream Python setters.
pub fn scalar<'py>(py: Python<'py>, value: &QubesScalar) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        QubesScalar::Clear => py.None().into_bound(py),
        QubesScalar::Flag(value) => value.into_pyobject(py)?.to_owned().into_any(),
        QubesScalar::Text(value) => value.into_pyobject(py)?.into_any(),
        QubesScalar::Number(value) => python_number(py, value)?,
    })
}

fn python_number<'py>(py: Python<'py>, value: &serde_json::Number) -> PyResult<Bound<'py, PyAny>> {
    if let Some(value) = value.as_i64() {
        Ok(value.into_pyobject(py)?.into_any())
    } else if let Some(value) = value.as_u64() {
        Ok(value.into_pyobject(py)?.into_any())
    } else {
        Ok(value.as_f64().unwrap().into_pyobject(py)?.into_any())
    }
}

/// Replace Qubes pool/volume references with identities and reject unknown object types.
pub fn plain(value: &Bound<'_, PyAny>) -> Result<Value> {
    let py = value.py();
    if value.is_none() {
        return Ok(Value::Null);
    }
    if value.is_instance_of::<PyBool>() {
        return Ok(Value::from(value.extract::<bool>()?));
    }
    if value.is_instance_of::<PyInt>() {
        return Ok(match value.extract::<i64>() {
            Ok(value) => Value::from(value),
            Err(_) => Value::from(value.extract::<u64>()?),
        });
    }
    if value.is_instance_of::<PyFloat>() {
        let number = value.extract::<f64>()?;
        return serde_json::Number::from_f64(number)
            .map(Value::Number)
            .ok_or_else(|| anyhow::anyhow!("non-finite upstream number"));
    }
    if value.is_instance_of::<PyString>() {
        return Ok(Value::from(value.extract::<String>()?));
    }
    if let Ok(values) = value.cast::<PyDict>() {
        return values
            .iter()
            .map(|(key, value)| Ok((key.extract::<String>()?, plain(&value)?)))
            .collect::<Result<serde_json::Map<_, _>>>()
            .map(Value::Object);
    }
    if value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>() {
        return value
            .try_iter()?
            .map(|value| plain(&value?))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array);
    }

    let storage = py.import("qubes.storage")?;
    if value.is_instance(&storage.getattr("Volume")?)? {
        return Ok(serde_json::to_value(identity(value)?)?);
    }
    if value.is_instance(&storage.getattr("Pool")?)? {
        return Ok(Value::from(value.getattr("name")?.extract::<String>()?));
    }

    bail!(
        "unsupported upstream value: {kind}",
        kind = value.get_type().name()?
    );
}

/// Read stable storage identities without retaining references to upstream object graphs.
pub fn identity(volume: &Bound<'_, PyAny>) -> Result<VolumeIdentity> {
    Ok(VolumeIdentity {
        pool: volume.getattr("pool")?.getattr("name")?.extract()?,
        vid: volume.getattr("vid")?.extract()?,
    })
}

/// Preserve absent optional attributes while allowing property getter failures to propagate.
pub fn optional<'py>(value: &Bound<'py, PyAny>, name: &str) -> PyResult<Bound<'py, PyAny>> {
    match value.getattr(name) {
        Ok(value) => Ok(value),
        Err(error) if error.is_instance_of::<pyo3::exceptions::PyAttributeError>(value.py()) => {
            Ok(value.py().None().into_bound(value.py()))
        }
        Err(error) => Err(error),
    }
}
